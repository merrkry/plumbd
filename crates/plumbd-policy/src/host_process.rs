use crate::{PolicyState, bindings::wit_process};
#[cfg(feature = "process")]
use bytes::BytesMut;
#[cfg(feature = "process")]
use core::pin::Pin;
#[cfg(feature = "process")]
use core::task::{Context as TaskContext, Poll};
#[cfg(feature = "process")]
use std::process::Stdio;
use std::sync::Arc;
#[cfg(feature = "process")]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
#[cfg(feature = "process")]
use tokio::sync::oneshot;
use wasmtime::component::{Accessor, HasSelf, Resource, StreamReader};
#[cfg(feature = "process")]
use wasmtime::{
    StoreContextMut,
    component::{Destination, FutureReader, Source, StreamConsumer, StreamProducer, StreamResult},
};

#[cfg(feature = "process")]
const STREAM_BUF_CAP: usize = 8192;

/// Handle to a spawned child process stored in Wasmtime's `ResourceTable`.
///
/// Dropping this handle does not terminate the child process. Call `kill()`
/// explicitly to terminate it; policy shutdown kills and reaps all remaining
/// children via `driver_ctx`.
pub struct HostChild {
    kill_notify: Arc<Notify>,
}

#[cfg(feature = "process")]
struct AsyncReadProducer<R> {
    reader: Pin<Box<R>>,
}

#[cfg(feature = "process")]
impl<R> AsyncReadProducer<R> {
    fn new(reader: R) -> Self {
        Self {
            reader: Box::pin(reader),
        }
    }
}

#[cfg(feature = "process")]
impl<D, R: AsyncRead + Send + 'static> StreamProducer<D> for AsyncReadProducer<R> {
    type Item = u8;
    type Buffer = BytesMut;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }

        let mut dst = dst.as_direct(store, STREAM_BUF_CAP);
        let mut buf = ReadBuf::new(dst.remaining()?);
        match self.reader.as_mut().poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len();
                dst.mark_written(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Ok(StreamResult::Dropped)),
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "process")]
struct AsyncWriteConsumer<W> {
    writer: Pin<Box<W>>,
    flush_pending: bool,
}

#[cfg(feature = "process")]
impl<W> AsyncWriteConsumer<W> {
    fn new(writer: W) -> Self {
        Self {
            writer: Box::pin(writer),
            flush_pending: false,
        }
    }
}

#[cfg(feature = "process")]
impl<D, W: AsyncWrite + Send + 'static> StreamConsumer<D> for AsyncWriteConsumer<W> {
    type Item = u8;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        store: StoreContextMut<D>,
        source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if self.flush_pending {
            return match self.writer.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.flush_pending = false;
                    Poll::Ready(Ok(StreamResult::Completed))
                }
                Poll::Ready(Err(_)) => Poll::Ready(Ok(StreamResult::Dropped)),
                Poll::Pending if finish => {
                    self.flush_pending = false;
                    Poll::Ready(Ok(StreamResult::Cancelled))
                }
                Poll::Pending => Poll::Pending,
            };
        }

        let mut src = source.as_direct(store);
        let bytes = src.remaining()?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }

        match self.writer.as_mut().poll_write(cx, bytes) {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(StreamResult::Dropped)),
            Poll::Ready(Ok(n)) => {
                src.mark_read(n);
                match self.writer.as_mut().poll_flush(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(StreamResult::Completed)),
                    Poll::Ready(Err(_)) => Poll::Ready(Ok(StreamResult::Dropped)),
                    Poll::Pending => {
                        self.flush_pending = true;
                        Poll::Pending
                    }
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Ok(StreamResult::Dropped)),
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl wit_process::HostChild for PolicyState {
    fn kill(&mut self, self_: Resource<HostChild>) -> Result<(), wit_process::ProcessError> {
        let child = self
            .table
            .get(&self_)
            .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
        child.kill_notify.notify_one();
        Ok(())
    }

    fn drop(&mut self, rep: Resource<HostChild>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_process::Host for PolicyState {}

impl wit_process::HostWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn spawn(
        accessor: &Accessor<PolicyState, Self>,
        options: wit_process::SpawnOptions,
        stdin: Option<StreamReader<u8>>,
    ) -> Result<wit_process::SpawnedChild, wit_process::ProcessError> {
        let (allowed, driver_ctx) = accessor.with(|mut store| {
            let state = store.get();
            (state.allow_subprocess, state.driver_ctx.clone())
        });

        #[cfg(not(feature = "process"))]
        {
            let _ = (allowed, driver_ctx, options);
            if let Some(mut stdin) = stdin {
                let _ = stdin.close_with(accessor);
            }
            return Err(wit_process::ProcessError::Unsupported);
        }

        #[cfg(feature = "process")]
        {
            if !allowed {
                if let Some(mut stdin) = stdin {
                    let _ = stdin.close_with(accessor);
                }
                return Err(wit_process::ProcessError::Unsupported);
            }

            if driver_ctx.is_cancelled() {
                if let Some(mut stdin) = stdin {
                    let _ = stdin.close_with(accessor);
                }
                return Err(wit_process::ProcessError::Io(
                    "policy is shutting down".into(),
                ));
            }

            let mut cmd = tokio::process::Command::new(&options.program);
            cmd.args(&options.args);
            if options.clear_env {
                cmd.env_clear();
            }
            cmd.envs(options.env);
            if let Some(cwd) = options.cwd {
                cmd.current_dir(cwd);
            }
            cmd.stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
            cmd.kill_on_drop(true);

            let mut child = match cmd.spawn() {
                Ok(child) => child,
                Err(err) => {
                    if let Some(mut stdin) = stdin {
                        let _ = stdin.close_with(accessor);
                    }
                    return Err(wit_process::ProcessError::Io(err.to_string()));
                }
            };

            let child_stdin = child.stdin.take();
            let child_stdout = child
                .stdout
                .take()
                .ok_or_else(|| wit_process::ProcessError::Io("missing child stdout".into()))?;
            let child_stderr = child
                .stderr
                .take()
                .ok_or_else(|| wit_process::ProcessError::Io("missing child stderr".into()))?;

            let kill_notify = Arc::new(Notify::new());
            let kill_wait = kill_notify.clone();
            let (status_tx, status_rx) =
                oneshot::channel::<Result<wit_process::ExitStatus, wit_process::ProcessError>>();

            // Use `spawn_unaborted` so the `wait_ctx.cancelled()` arm executes on
            // policy shutdown, explicitly killing and reaping the child before
            // `driver_ctx.wait()` returns.
            let wait_ctx = driver_ctx.clone();
            let spawned = driver_ctx.spawn_unaborted(async move {
                let result = tokio::select! {
                    biased;
                    _ = wait_ctx.cancelled() => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        Err(wit_process::ProcessError::Io("policy shutting down".into()))
                    }
                    () = kill_wait.notified() => {
                        let _ = child.kill().await;
                        match child.wait().await {
                            Ok(status) => Ok(wit_process::ExitStatus {
                                code: status.code(),
                                success: status.success(),
                            }),
                            Err(err) => Err(wit_process::ProcessError::Io(err.to_string())),
                        }
                    }
                    waited = child.wait() => match waited {
                        Ok(status) => Ok(wit_process::ExitStatus {
                            code: status.code(),
                            success: status.success(),
                        }),
                        Err(err) => Err(wit_process::ProcessError::Io(err.to_string())),
                    },
                };
                let _ = status_tx.send(result);
            });

            if spawned.is_err() {
                if let Some(mut stdin) = stdin {
                    let _ = stdin.close_with(accessor);
                }
                return Err(wit_process::ProcessError::Io(
                    "policy is shutting down".into(),
                ));
            }

            accessor.with(|mut store| {
                if let (Some(stdin_stream), Some(child_stdin)) = (stdin, child_stdin) {
                    stdin_stream
                        .pipe(&mut store, AsyncWriteConsumer::new(child_stdin))
                        .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
                }
                let stdout = StreamReader::new(&mut store, AsyncReadProducer::new(child_stdout))
                    .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
                let stderr = StreamReader::new(&mut store, AsyncReadProducer::new(child_stderr))
                    .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
                let status = FutureReader::new(&mut store, async move {
                    let out = status_rx.await.unwrap_or_else(|_| {
                        Err(wit_process::ProcessError::Io(
                            "child wait task terminated".into(),
                        ))
                    });
                    Ok::<_, wasmtime::Error>(out)
                })
                .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
                let child_res = store
                    .get()
                    .table
                    .push(HostChild { kill_notify })
                    .map_err(|err| wit_process::ProcessError::Io(err.to_string()))?;
                Ok(wit_process::SpawnedChild {
                    child: child_res,
                    stdout,
                    stderr,
                    status,
                })
            })
        }
    }
}
