use crate::{
    TlsError, alert::AlertDescription, common::decrypted_buffer_info::DecryptedBufferInfo,
    config::TlsCipherSuite, handshake::ServerHandshake, record::ServerRecord,
};

pub struct DecryptedReadHandler<'a> {
    pub buffer_info: &'a mut DecryptedBufferInfo,
    pub is_open: &'a mut bool,
}

impl DecryptedReadHandler<'_> {
    pub fn handle<CipherSuite: TlsCipherSuite>(
        &mut self,
        record: ServerRecord<'_, CipherSuite>,
    ) -> Result<(), TlsError> {
        match record {
            ServerRecord::ApplicationData(data) => {
                self.buffer_info.offset = data.data.start();
                self.buffer_info.len = data.data.len();
                self.buffer_info.consumed = 0;
                Ok(())
            }
            ServerRecord::Alert(alert) => {
                if let AlertDescription::CloseNotify = alert.description {
                    *self.is_open = false;
                    Err(TlsError::ConnectionClosed)
                } else {
                    Err(TlsError::InternalError)
                }
            }
            ServerRecord::ChangeCipherSpec(_) => Err(TlsError::InternalError),
            ServerRecord::Handshake(ServerHandshake::NewSessionTicket(_)) => {
                // TODO: we should validate extensions and abort. We can do this automatically
                // as long as the connection is unsplit, however, split connections must be aborted
                // by the user.
                Ok(())
            }
            ServerRecord::Handshake(_) => Err(TlsError::InvalidHandshake),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Aes128GcmSha256;
    use crate::handshake::certificate::CertificateRef;

    #[test]
    fn a_handshake_message_after_the_handshake_is_refused() {
        let mut buffer_info = DecryptedBufferInfo::default();
        let mut is_open = true;
        let mut handler = DecryptedReadHandler {
            buffer_info: &mut buffer_info,
            is_open: &mut is_open,
        };
        let record = ServerRecord::<Aes128GcmSha256>::Handshake(ServerHandshake::Certificate(
            CertificateRef::with_context(&[]),
        ));
        let result = handler.handle(record);
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }
}
