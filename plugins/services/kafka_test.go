//go:build plugin_kafka || !plugin_selective

package services

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

func writeKafkaTestResponse(conn net.Conn, corrID int32, payload []byte) error {
	total := 4 + len(payload)
	buf := make([]byte, 4+total)
	binary.BigEndian.PutUint32(buf[0:4], uint32(total))
	binary.BigEndian.PutUint32(buf[4:8], uint32(corrID))
	copy(buf[8:], payload)
	_, err := conn.Write(buf)
	return err
}

func readKafkaTestRequest(conn net.Conn) (apiKey int16, corrID int32, err error) {
	var lenBuf [4]byte
	if _, err = io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, 0, err
	}
	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	msg := make([]byte, msgLen)
	if _, err = io.ReadFull(conn, msg); err != nil {
		return 0, 0, err
	}
	apiKey = int16(binary.BigEndian.Uint16(msg[0:2]))
	corrID = int32(binary.BigEndian.Uint32(msg[4:8]))
	return apiKey, corrID, nil
}

func TestKafkaDetectsUnauthorizedAccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					apiKey, corrID, err := readKafkaTestRequest(c)
					if err != nil {
						return
					}
					switch apiKey {
					case 18: // ApiVersions: error_code=0, api_versions_len=0
						_ = writeKafkaTestResponse(c, corrID, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
					case 3: // Metadata v0: 1 broker (node_id=1, host="127.0.0.1", port=9092), 0 topics
						host := "127.0.0.1"
						meta := make([]byte, 0, 32)
						meta = binary.BigEndian.AppendUint32(meta, 1) // brokers count
						meta = binary.BigEndian.AppendUint32(meta, 1) // node_id
						meta = binary.BigEndian.AppendUint16(meta, uint16(len(host)))
						meta = append(meta, host...)
						meta = binary.BigEndian.AppendUint32(meta, 9092) // port
						meta = binary.BigEndian.AppendUint32(meta, 0)    // topics count
						_ = writeKafkaTestResponse(c, corrID, meta)
					}
				}
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	cfg := common.NewConfig()
	cfg.Timeout = 2 * time.Second
	cfg.Output.Silent = true
	session := common.NewScanSession(cfg, common.NewState(), &common.FlagVars{})
	info := &common.HostInfo{Host: "127.0.0.1", Port: addr.Port}

	res := NewKafkaPlugin().Scan(context.Background(), info, session)
	if res == nil || !res.Success || res.Type != plugins.ResultTypeVuln {
		t.Fatalf("KafkaPlugin.Scan() = %#v, want unauthorized vuln result", res)
	}
}
