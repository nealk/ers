// Package testsshd implements a minimal, in-process SSH server with an
// SFTP subsystem, used only by integration tests to exercise ers's
// real SSH/SFTP client code path without depending on an external
// sshd, Docker, or the network.
package testsshd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Server is a running in-process test SSH/SFTP server.
type Server struct {
	Addr     string // "host:port" the server is listening on
	HostKey  ssh.PublicKey
	User     string
	Password string

	listener net.Listener
}

// Start launches a test SSH server on 127.0.0.1 with an ephemeral host
// key, accepting only the given username/password combination, and
// serving SFTP requests directly against the real OS filesystem
// (scoped by whatever paths the client requests, same as a real
// sshd+sftp-server would).
func Start(user, password string) (*Server, error) {
	signer, pub, err := generateHostKey()
	if err != nil {
		return nil, fmt.Errorf("generate host key: %w", err)
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if conn.User() == user && string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication rejected for %q", conn.User())
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	srv := &Server{
		Addr:     listener.Addr().String(),
		HostKey:  pub,
		User:     user,
		Password: password,
		listener: listener,
	}

	go srv.serve(config)
	return srv, nil
}

// Close stops the server and closes its listener.
func (s *Server) Close() error {
	return s.listener.Close()
}

func (s *Server) serve(config *ssh.ServerConfig) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return // listener closed
		}
		go s.handleConn(conn, config)
	}
}

func (s *Server) handleConn(conn net.Conn, config *ssh.ServerConfig) {
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		conn.Close()
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go handleSession(channel, requests)
	}
}

func handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		ok := false
		if req.Type == "subsystem" && len(req.Payload) >= 4 {
			// SSH string encoding: 4-byte big-endian length prefix
			// followed by the subsystem name.
			if string(req.Payload[4:]) == "sftp" {
				ok = true
			}
		}
		req.Reply(ok, nil)
		if !ok {
			continue
		}

		server, err := sftp.NewServer(channel)
		if err != nil {
			return
		}
		_ = server.Serve()
		server.Close()
		return
	}
}

func generateHostKey() (ssh.Signer, ssh.PublicKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return signer, signer.PublicKey(), nil
}
