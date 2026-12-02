package engine

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
)

// pipeCDP uses Chromium's null-delimited JSON transport, without a TCP listener.
type pipeCDP struct {
	reader *bufio.Reader
	writer io.Writer
}

func (p *pipeCDP) Send(message []byte) error {
	if bytes.IndexByte(message, 0) >= 0 {
		return fmt.Errorf("CDP message contains a pipe delimiter")
	}
	frame := append(append(make([]byte, 0, len(message)+1), message...), 0)
	n, err := p.writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (p *pipeCDP) Read() ([]byte, error) {
	const maxMessage = 32 << 20
	var message []byte
	for {
		part, err := p.reader.ReadSlice(0)
		if len(message)+len(part) > maxMessage {
			return nil, fmt.Errorf("CDP pipe message exceeds size limit")
		}
		message = append(message, part...)
		if err == nil {
			return message[:len(message)-1], nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && len(message) != 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
}
