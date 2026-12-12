package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

type transport interface {
	bulk(read bool, data []byte, timeoutMS int) (int, error)
	close()
}

func transfer(c transport, seq, kind byte, data []byte) ([]byte, error) {
	packet := make([]byte, 10, len(data)+10)
	packet[0], packet[6] = kind, seq
	binary.LittleEndian.PutUint32(packet[1:], uint32(len(data)))
	packet = append(packet, data...)
	n, err := c.bulk(false, packet, 2500)
	if err != nil {
		return nil, err
	}
	if n != len(packet) {
		return nil, errors.New("неполная запись USB")
	}
	deadline := time.Now().Add(85 * time.Second)
	buf := make([]byte, 2112)
	defer clear(buf)
	for time.Now().Before(deadline) {
		n, err = c.bulk(true, buf[:64], max(1, int(time.Until(deadline).Milliseconds())))
		if err != nil {
			return nil, err
		}
		if n < 10 || buf[0] != 0x80 || buf[5] != 0 || buf[6] != seq {
			return nil, errors.New("неверный заголовок CCID")
		}
		need := 10 + int(binary.LittleEndian.Uint32(buf[1:5]))
		if need > 2058 {
			return nil, errors.New("ответ CCID слишком длинный")
		}
		for n < need {
			m, e := c.bulk(true, buf[n:n+64], 2000)
			if e != nil {
				return nil, e
			}
			if m == 0 {
				return nil, errors.New("неполный ответ CCID")
			}
			n += m
		}
		if n != need || buf[7]&0x40 != 0 {
			return nil, errors.New("ошибка CCID")
		}
		if buf[7]&0x80 != 0 {
			continue
		}
		return append([]byte(nil), buf[10:n]...), nil
	}
	return nil, errors.New("истекло время ожидания платы")
}
func board(op byte, wrap []byte) ([]byte, error) {
	c, err := openBoard()
	if err != nil {
		return nil, err
	}
	defer c.close()
	return cardCommand(c, op, wrap)
}
func cardCommand(c transport, op byte, wrap []byte) ([]byte, error) {
	if op < 1 || op > 3 || (op == 3 && len(wrap) != wrapSize) || (op != 3 && len(wrap) != 0) {
		return nil, invalid
	}
	if _, err := transfer(c, 0, 0x62, nil); err != nil {
		return nil, err
	}
	seq := byte(0)
	exchange := func(cmd []byte) ([]byte, error) {
		seq++
		r, err := transfer(c, seq, 0x6f, cmd)
		if err != nil {
			return nil, err
		}
		if len(r) < 2 {
			return nil, errors.New("нет статуса APDU")
		}
		sw := binary.BigEndian.Uint16(r[len(r)-2:])
		if sw != 0x9000 {
			clear(r)
			switch sw {
			case 0x6986:
				return nil, errors.New("ключ уже создан, используй public")
			case 0x6d00:
				return nil, errors.New("прошивка не поддерживает OMV PQ")
			case 0x6a88:
				return nil, errors.New("нет ключа OMV PQ или P-256")
			case 0x6985:
				return nil, errors.New("операция отменена или недоступна")
			}
			return nil, fmt.Errorf("плата вернула %04X", sw)
		}
		return r[:len(r)-2], nil
	}
	if _, err := exchange([]byte{0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0}); err != nil {
		return nil, err
	}
	cmd := []byte{0x80, 0xf3, op, 0x82, 0}
	if op == 1 {
		cmd[3] = 0x83
	}
	need := pkSize
	if op == 3 {
		need = 32
		cmd = append(binary.BigEndian.AppendUint16(cmd, wrapSize), wrap...)
	}
	r, err := exchange(binary.BigEndian.AppendUint16(cmd, uint16(need)))
	if err != nil {
		return nil, err
	}
	if len(r) != need {
		clear(r)
		return nil, errors.New("неверная длина ответа платы")
	}
	return r, nil
}
