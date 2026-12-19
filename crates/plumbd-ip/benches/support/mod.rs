use futures_util::TryFutureExt;
use plumbd_core::Context;
use plumbd_ip::{IpStack, memory};
use std::io;

pub fn start_pair<const N: usize>(
    ctx: &Context,
    (left, left_tx): (IpStack, [memory::Sender; N]),
    (right, right_tx): (IpStack, [memory::Sender; N]),
) -> io::Result<impl Future<Output = io::Result<()>>> {
    let left = left.start(ctx.clone(), ctx.clone())?;
    let right = right.start(ctx.clone(), ctx.clone())?;
    // Keep each successful stack's writers in its task result until both
    // stacks have stopped. An error still closes that side of the link.
    let left = tokio::spawn(left.map_ok(move |()| left_tx));
    let right = tokio::spawn(right.map_ok(move |()| right_tx));
    Ok(async move {
        let (left, right) = tokio::join!(left, right);
        left??;
        right??;
        Ok(())
    })
}
