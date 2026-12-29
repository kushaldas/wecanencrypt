//! Keep errors from the caller's streams distinct from errors inside pgp.

use std::io::{self, Read, Write};

use crate::error::{Error, Result};

/// pgp can skip a failed keyring read as an incomplete packet. Conversely,
/// its signing reader reports signing failures as io::ErrorKind::InvalidData.
/// Record the original error at the stream boundary in both cases.
pub(crate) struct TrackedIo<S> {
    inner: S,
    failure: Option<io::Error>,
}

impl<S> TrackedIo<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            failure: None,
        }
    }

    fn try_io<T>(&mut self, mut op: impl FnMut(&mut S) -> io::Result<T>) -> io::Result<T> {
        loop {
            match op(&mut self.inner) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(self.failure.get_or_insert(e).kind().into()),
                Ok(value) => return Ok(value),
            }
        }
    }

    pub(crate) fn finish<T>(self, result: Result<T>) -> Result<T> {
        match self.failure {
            Some(err) => Err(Error::Io(err)),
            None => result,
        }
    }
}

impl<R: Read> Read for TrackedIo<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A parser may try to recover from a failed packet and keep reading.
        if self.failure.is_some() {
            return Ok(0);
        }
        self.try_io(|reader| reader.read(buf))
    }
}

impl<W: Write> Write for TrackedIo<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.try_io(|writer| match writer.write(buf) {
            Ok(0) if !buf.is_empty() => Err(io::ErrorKind::WriteZero.into()),
            other => other,
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.try_io(Write::flush)
    }
}
