package smb2

import "github.com/cloudsoda/go-smb2/internal/smb2"

// SessionSecurityInfo contains information about the negotiated SMB security.
type SessionSecurityInfo struct {
	SMBDialect                     uint16
	NegotiatedCipher               uint16
	ServerRequiresEncryptedSession bool
	ServerRequiresEncryptedShare   bool
}

// securityInfo returns the security information available at session level.
func (s *session) securityInfo() SessionSecurityInfo {
	return SessionSecurityInfo{
		SMBDialect:                     s.dialect,
		NegotiatedCipher:               s.cipherId,
		ServerRequiresEncryptedSession: s.sessionFlags&smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA != 0,
	}
}

// SessionSecurityInfo returns the negotiated security information for the
// SMB session. Share-level encryption requirements are not included.
func (c *Session) SessionSecurityInfo() SessionSecurityInfo {
	return c.s.securityInfo()
}

// SessionSecurityInfo returns the negotiated security information for the
// SMB session and the encryption requirement of this share.
func (fs *Share) SessionSecurityInfo() SessionSecurityInfo {
	info := fs.session.securityInfo()
	info.ServerRequiresEncryptedShare = fs.shareFlags&smb2.SMB2_SHAREFLAG_ENCRYPT_DATA != 0
	return info
}
