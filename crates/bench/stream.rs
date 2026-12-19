use std::{
    io,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const BLOCK: usize = 64 * 1024;

// Count complete blocks at the receiver. A warmup of zero still transfers
// one block so a lazy handshake or initial response isn't part of the rate.
pub async fn mib_per_second(
    mut writer: impl AsyncWrite + Unpin,
    mut reader: impl AsyncRead + Unpin,
    warmup: Duration,
    sample: Duration,
) -> io::Result<f64> {
    let send = async {
        let mut data = vec![0x5a; BLOCK];
        for seq in 0u64.. {
            data[..8].copy_from_slice(&seq.to_le_bytes());
            writer.write_all(&data).await?;
        }
        Err(io::Error::other("sender ended early"))
    };
    let receive = async {
        let mut data = vec![0; BLOCK];
        let mut expected = vec![0x5a; BLOCK];
        let mut sequence = 0u64;
        let mut phase = async |duration: Duration| {
            let first = sequence;
            let start = Instant::now();
            loop {
                reader.read_exact(&mut data).await?;
                expected[..8].copy_from_slice(&sequence.to_le_bytes());
                assert!(data == expected, "corrupt block {sequence}");
                sequence += 1;
                let elapsed = start.elapsed();
                if elapsed >= duration {
                    return io::Result::Ok(((sequence - first) * BLOCK as u64, elapsed));
                }
            }
        };
        phase(warmup).await?;
        let (bytes, elapsed) = phase(sample).await?;
        Ok(bytes as f64 / (1024. * 1024.) / elapsed.as_secs_f64())
    };
    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}
