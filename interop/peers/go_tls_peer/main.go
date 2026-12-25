package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
)

func parseCurves(mode string) ([]tls.CurveID, error) {
	switch mode {
	case "hybrid":
		return []tls.CurveID{tls.X25519MLKEM768}, nil
	case "x25519":
		return []tls.CurveID{tls.X25519}, nil
	case "default":
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, nil
	default:
		return nil, fmt.Errorf("unknown curve mode: %s", mode)
	}
}

func curveName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P256"
	case tls.CurveP384:
		return "P384"
	default:
		return fmt.Sprintf("0x%04x", uint16(id))
	}
}

func runServer(addr, certFile, keyFile, curveMode string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load keypair: %w", err)
	}
	curves, err := parseCurves(curveMode)
	if err != nil {
		return err
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
	}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer ln.Close()

	// Print bound address on stdout for the Rust test harness.
	fmt.Printf("READY %s\n", ln.Addr().String())

	conn, err := ln.Accept()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	st := tlsConn.ConnectionState()
	fmt.Printf("HANDSHAKE version=0x%04x curve=%s cipher=%s\n",
		st.Version, curveName(st.CurveID), tls.CipherSuiteName(st.CipherSuite))

	buf := make([]byte, 65536)
	n, err := tlsConn.Read(buf)
	if err != nil && err != io.EOF {
		return fmt.Errorf("read: %w", err)
	}
	reply := append([]byte("go-echo:"), buf[:n]...)
	if _, err := tlsConn.Write(reply); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func runClient(addr, caFile, serverName, curveMode, message string) error {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("read CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("parse CA PEM failed")
	}
	curves, err := parseCurves(curveMode)
	if err != nil {
		return err
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		ServerName:       serverName,
		CurvePreferences: curves,
	}
	rawConn, err := net.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	st := tlsConn.ConnectionState()
	fmt.Printf("HANDSHAKE version=0x%04x curve=%s cipher=%s\n",
		st.Version, curveName(st.CurveID), tls.CipherSuiteName(st.CipherSuite))

	if _, err := tlsConn.Write([]byte(message)); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, 65536)
	n, err := tlsConn.Read(buf)
	if err != nil && err != io.EOF {
		return fmt.Errorf("read: %w", err)
	}
	fmt.Printf("REPLY %s\n", string(buf[:n]))
	return nil
}

func main() {
	mode := flag.String("mode", "", "server or client")
	addr := flag.String("addr", "127.0.0.1:0", "listen or dial address")
	cert := flag.String("cert", "", "certificate PEM file (server)")
	key := flag.String("key", "", "private key PEM file (server)")
	ca := flag.String("ca", "", "root CA PEM file (client)")
	serverName := flag.String("server-name", "localhost", "SNI / hostname (client)")
	curves := flag.String("curves", "hybrid", "hybrid, x25519, or default")
	msg := flag.String("msg", "hello-from-go", "message payload (client)")
	flag.Parse()

	var err error
	switch *mode {
	case "server":
		err = runServer(*addr, *cert, *key, *curves)
	case "client":
		err = runClient(*addr, *ca, *serverName, *curves, *msg)
	default:
		err = fmt.Errorf("invalid -mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
}
