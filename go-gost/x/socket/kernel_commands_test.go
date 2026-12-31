package socket

import (
	"encoding/json"
	"net"
	"testing"

	"github.com/go-gost/x/internal/util/crypto"
	"github.com/gorilla/websocket"
)

func TestKernelPickUDPPort(t *testing.T) {
	reporter, panel := newTCPPingTestReporter(t)
	cipher, err := crypto.NewAESCrypto("test-loopback-node")
	if err != nil {
		t.Fatal(err)
	}
	reporter.aesCrypto = cipher
	request := []byte(`{"type":"KernelPickUDPPort","requestId":"pick","data":{"exclude":[30000]}}`)
	reporter.handleReceivedMessage(websocket.TextMessage, reporter.encryptPayload(request))
	var envelope struct {
		Encrypted bool
		Data      string
	}
	if err := panel.ReadJSON(&envelope); err != nil || !envelope.Encrypted {
		t.Fatalf("expected encrypted reply: %v", err)
	}
	raw, err := cipher.Decrypt(envelope.Data)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		CommandResponse
		Data struct{ Port int } `json:"data"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	port := reply.Data.Port
	if !reply.Success || reply.Type != "KernelPickUDPPortResponse" || reply.RequestId != "pick" || port <= 0 || port == 30000 {
		t.Fatalf("unexpected reply: %s", raw)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("target port was not released: %v", err)
	}
	conn.Close()
}

func TestKernelPickUDPPortExhausted(t *testing.T) {
	all := make([]int, 65535)
	for i := range all {
		all[i] = i + 1
	}
	if _, err := handleKernelCommand("KernelPickUDPPort", map[string][]int{"exclude": all}); err == nil {
		t.Fatal("selected an excluded port")
	}
}

func TestKernelPickTsubasaTunInvalidExclude(t *testing.T) {
	reporter, panel := newTCPPingTestReporter(t)
	request := []byte(`{"type":"KernelPickTsubasaTun","requestId":"tun","data":{"exclude":[1]}}`)
	reporter.handleReceivedMessage(websocket.TextMessage, request)
	var reply CommandResponse
	if err := panel.ReadJSON(&reply); err != nil {
		t.Fatal(err)
	}
	if reply.Type != "KernelPickTsubasaTunResponse" || reply.RequestId != "tun" || reply.Success {
		t.Fatalf("unexpected TUN allocation reply: %+v", reply)
	}
}
