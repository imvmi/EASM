package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"easm/internal/netprobe/engine/ratelimiter"
)

type synReply struct {
	port  uint16
	ack   uint32
	flags byte
}

// Native IPv4 SYN uses OS raw IP sockets rather than libpcap. The kernel supplies
// IPv4 headers and resets unsolicited SYN/ACKs; no connection is established.
// A bound TCP port reserves the local source tuple for this scan's lifetime.
func scanSYN(parent context.Context, ip string, ports []uint16, opts PortOptions, emit func(PortObservation) error) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%w: raw SYN currently supported on Linux", ErrSYNUnavailable)
	}
	dst := net.ParseIP(ip).To4()
	if dst == nil {
		return fmt.Errorf("%w: IPv6 uses Connect", ErrSYNUnavailable)
	}
	route, err := (&net.Dialer{}).DialContext(parent, "udp4", net.JoinHostPort(ip, "9"))
	if err != nil {
		return err
	}
	src := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	sourcePort, releaseSource, err := reserveSYNSource(src)
	if err != nil {
		return err
	}
	defer releaseSource()
	conn, err := net.DialIP("ip4:tcp", &net.IPAddr{IP: src}, &net.IPAddr{IP: dst})
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EAFNOSUPPORT) {
			return fmt.Errorf("%w: %w", ErrSYNUnavailable, err)
		}
		return errors.Join(err, parent.Err())
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var mu sync.Mutex
	pending := map[uint16]chan synReply{}
	readDone := make(chan error, 1)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := conn.ReadFromIP(buffer)
			if err != nil {
				readDone <- err
				cancel()
				return
			}
			if !peer.IP.Equal(dst) || n < 20 {
				continue
			}
			packet := buffer[:n]
			if binary.BigEndian.Uint16(packet[2:4]) != sourcePort {
				continue
			}
			header := int(packet[12]>>4) * 4
			if header < 20 || header > n {
				continue
			}
			reply := synReply{binary.BigEndian.Uint16(packet[:2]), binary.BigEndian.Uint32(packet[8:12]), packet[13]}
			mu.Lock()
			ch := pending[reply.port]
			if ch != nil {
				select {
				case ch <- reply:
				default:
				}
			}
			mu.Unlock()
		}
	}()
	jobs := make(chan uint16)
	results := make(chan PortObservation, min(opts.Concurrency, len(ports)))
	failures := make(chan error, 1)
	limiter := ratelimiter.New(opts.Rate)
	var workers sync.WaitGroup
	for i := 0; i < min(opts.Concurrency, len(ports)); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for port := range jobs {
				ch := make(chan synReply, 4)
				mu.Lock()
				pending[port] = ch
				mu.Unlock()
				for attempt := 0; attempt <= opts.Retries; attempt++ {
					if err := limiter.Wait(ctx); err != nil {
						break
					}
					var nonce [4]byte
					if _, err := rand.Read(nonce[:]); err != nil {
						select {
						case failures <- err:
						default:
						}
						cancel()
						break
					}
					seq := binary.BigEndian.Uint32(nonce[:])
					packet := synPacket(src, dst, sourcePort, port, seq)
					if _, err := conn.Write(packet); err != nil {
						select {
						case failures <- err:
						default:
						}
						cancel()
						break
					}
					status := "filtered"
					timer := time.NewTimer(opts.Timeout)
				wait:
					for {
						select {
						case <-ctx.Done():
							break wait
						case <-timer.C:
							break wait
						case reply := <-ch:
							if reply.ack != seq+1 || reply.flags&0x10 == 0 {
								continue
							}
							if reply.flags&0x04 != 0 {
								status = "closed"
								break wait
							}
							if reply.flags&0x12 == 0x12 {
								status = "open"
								break wait
							}
						}
					}
					timer.Stop()
					if ctx.Err() != nil {
						break
					}
					select {
					case results <- PortObservation{IP: ip, Port: port, Status: status, Attempt: attempt + 1, Mode: "syn"}:
					case <-ctx.Done():
					}
					if status != "filtered" {
						break
					}
				}
				mu.Lock()
				delete(pending, port)
				mu.Unlock()
				if ctx.Err() != nil {
					return
				}
			}
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		defer close(jobs)
		for _, port := range ports {
			select {
			case jobs <- port:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { workers.Wait(); close(results) }()
	var emitErr error
	for result := range results {
		if emitErr == nil {
			emitErr = emit(result)
			if emitErr != nil {
				cancel()
			}
		}
	}
	err = ctx.Err()
	conn.Close()
	readErr := <-readDone
	if errors.Is(readErr, net.ErrClosed) {
		readErr = nil
	}
	select {
	case failure := <-failures:
		err = errors.Join(err, failure)
	default:
	}
	return errors.Join(emitErr, err, readErr)
}

func synPacket(src, dst net.IP, sourcePort, destPort uint16, seq uint32) []byte {
	packet := make([]byte, 20)
	binary.BigEndian.PutUint16(packet[:2], sourcePort)
	binary.BigEndian.PutUint16(packet[2:4], destPort)
	binary.BigEndian.PutUint32(packet[4:8], seq)
	packet[12] = 5 << 4
	packet[13] = 2
	binary.BigEndian.PutUint16(packet[14:16], 65535)
	pseudo := make([]byte, 12)
	copy(pseudo[:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(packet)))
	var sum uint32
	for _, part := range [][]byte{pseudo, packet} {
		for i := 0; i < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i : i+2]))
		}
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(packet[16:18], ^uint16(sum))
	return packet
}
