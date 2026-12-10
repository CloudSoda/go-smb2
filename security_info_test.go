package smb2

import (
	"testing"

	"github.com/cloudsoda/go-smb2/internal/smb2"
)

func TestSessionSecurityInfo(t *testing.T) {
	s := &session{
		conn: &conn{
			dialect:  smb2.SMB311,
			cipherId: smb2.AES128GCM,
		},
		sessionFlags: smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA,
	}

	got := (&Session{s: s}).SessionSecurityInfo()

	want := SessionSecurityInfo{
		SMBDialect:                     smb2.SMB311,
		NegotiatedCipher:               smb2.AES128GCM,
		ServerRequiresEncryptedSession: true,
	}

	if got != want {
		t.Errorf("SessionSecurityInfo() = %+v, want %+v", got, want)
	}
}

func TestShareSessionSecurityInfo(t *testing.T) {
	s := &session{
		conn: &conn{
			dialect:  smb2.SMB311,
			cipherId: smb2.AES128GCM,
		},
		sessionFlags: smb2.SMB2_SESSION_FLAG_ENCRYPT_DATA,
	}

	encryptedShare := &Share{
		treeConn: &treeConn{
			session:    s,
			shareFlags: smb2.SMB2_SHAREFLAG_ENCRYPT_DATA,
		},
	}

	unencryptedShare := &Share{
		treeConn: &treeConn{
			session: s,
		},
	}

	encryptedWant := SessionSecurityInfo{
		SMBDialect:                     smb2.SMB311,
		NegotiatedCipher:               smb2.AES128GCM,
		ServerRequiresEncryptedSession: true,
		ServerRequiresEncryptedShare:   true,
	}

	unencryptedWant := SessionSecurityInfo{
		SMBDialect:                     smb2.SMB311,
		NegotiatedCipher:               smb2.AES128GCM,
		ServerRequiresEncryptedSession: true,
		ServerRequiresEncryptedShare:   false,
	}

	if got := encryptedShare.SessionSecurityInfo(); got != encryptedWant {
		t.Errorf("encrypted share: got %+v, want %+v", got, encryptedWant)
	}

	if got := unencryptedShare.SessionSecurityInfo(); got != unencryptedWant {
		t.Errorf("unencrypted share: got %+v, want %+v", got, unencryptedWant)
	}
}

func TestSessionSecurityInfoWithoutEncryption(t *testing.T) {
	s := &session{
		conn: &conn{
			dialect: smb2.SMB210,
		},
	}

	got := (&Session{s: s}).SessionSecurityInfo()

	want := SessionSecurityInfo{
		SMBDialect: smb2.SMB210,
	}

	if got != want {
		t.Errorf("SessionSecurityInfo() = %+v, want %+v", got, want)
	}
}
