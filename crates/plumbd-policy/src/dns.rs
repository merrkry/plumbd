//! Keep complete parsed messages on the host. The responder owns framing,
//! validation, EDNS negotiation and truncation for both entry points.
use crate::{
    PolicyState,
    bindings::{types::EngineError, wit_engine as wit},
    dispatch::Delivery,
    network::Result,
};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query as Question},
    rr::{Name, RData, Record, RecordType, rdata::CNAME},
};
use plumbd_core::{BoxFuture, CancelCause, Context, CoreError};
use plumbd_dns::{DnsHandler, DnsHandlerResult};
use std::net::IpAddr;
use tokio::sync::{mpsc, oneshot};
use wasmtime::component::Resource;

#[derive(Clone)]
pub struct Query(pub(crate) Message);
pub struct Response(pub(crate) Message);

impl Query {
    pub(crate) fn new(name: String, kind: u16) -> Result<Self> {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Question::query(parse_name(&name)?, kind.into()));
        Ok(Self(msg))
    }

    fn reply(&self, code: u16) -> Message {
        let mut msg = Message::response(self.0.metadata.id, self.0.metadata.op_code);
        msg.metadata.recursion_desired = self.0.metadata.recursion_desired;
        msg.metadata.recursion_available = true;
        msg.metadata.response_code = code.into();
        msg.add_query(self.0.queries[0].clone());
        msg
    }
}

fn parse_name(input: &str) -> Result<Name> {
    let mut name =
        Name::from_ascii(input).map_err(|e| EngineError::InvalidConfig(e.to_string()))?;
    name.set_fqdn(true);
    Ok(name)
}

impl PolicyState {
    fn dns_reply(&self, query: &Resource<Query>, code: u16) -> Result<Message> {
        let query = self
            .table
            .get(query)
            .map_err(|err| EngineError::Closed(err.to_string()))?;
        Ok(query.reply(code))
    }
}

impl wit::HostDnsQuery for PolicyState {
    fn drop(&mut self, r: Resource<Query>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }

    fn question(&mut self, r: Resource<Query>) -> wasmtime::Result<wit::Question> {
        let q = &self.table.get(&r)?.0.queries[0];
        Ok(wit::Question {
            name: q.name().to_ascii(),
            record_type: q.query_type().into(),
            dns_class: q.query_class().into(),
        })
    }

    fn addresses(
        &mut self,
        r: Resource<Query>,
        ips: Vec<String>,
        ttl: u32,
    ) -> Result<Resource<Response>> {
        let mut msg = self.dns_reply(&r, 0)?;
        let q = msg.queries[0].clone();
        for ip in ips {
            let addr = ip
                .parse::<IpAddr>()
                .map_err(|_| EngineError::InvalidConfig(format!("invalid address {ip}")))?;
            if matches!(
                (q.query_type(), addr),
                (RecordType::A, IpAddr::V4(_))
                    | (RecordType::AAAA, IpAddr::V6(_))
                    | (RecordType::ANY, _)
            ) {
                msg.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::from(addr)));
            }
        }
        self.push(Response(msg))
    }

    fn cname(&mut self, r: Resource<Query>, name: String, ttl: u32) -> Result<Resource<Response>> {
        let mut msg = self.dns_reply(&r, 0)?;
        msg.add_answer(Record::from_rdata(
            msg.queries[0].name().clone(),
            ttl,
            RData::CNAME(CNAME(parse_name(&name)?)),
        ));
        self.push(Response(msg))
    }

    fn reply(&mut self, r: Resource<Query>, code: u16) -> Result<Resource<Response>> {
        if code > 4095 {
            return Err(EngineError::InvalidConfig(
                "DNS response code exceeds 12 bits".into(),
            ));
        }
        self.push(Response(self.dns_reply(&r, code)?))
    }
}

impl wit::HostDnsResponse for PolicyState {
    fn drop(&mut self, r: Resource<Response>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

pub struct DnsRequest {
    pub(crate) ctx: Context,
    pub(crate) reply: oneshot::Sender<plumbd_dns::Result<DnsHandlerResult>>,
}

pub(crate) struct Call {
    query: Query,
    request: DnsRequest,
}

impl Delivery for Call {
    type Item = wit::DnsCall;
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        if self.request.reply.is_closed() {
            return Ok(None);
        }
        Ok(Some(wit::DnsCall {
            query: state.table.push(self.query)?,
            request: state.table.push(self.request)?,
        }))
    }
}

pub(crate) struct GuestDns(pub mpsc::Sender<Call>);
impl DnsHandler for GuestDns {
    fn handle<'a>(
        &'a self,
        ctx: &'a Context,
        query: Message,
    ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
        Box::pin(async move {
            let (ctx, cancel) = ctx.child();
            let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
            let (reply, rx) = oneshot::channel();
            self.0
                .send(Call {
                    query: Query(query),
                    request: DnsRequest { ctx, reply },
                })
                .await
                .map_err(|_| CoreError::Closed)?;
            rx.await.map_err(|_| CoreError::Closed)?
        })
    }
}
