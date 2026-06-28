package queue

import (
	"context"
	"log"

	"github.com/nats-io/nats.go"
)

type natsQueue struct {
	conn        *nats.Conn
	subscribers map[string]*nats.Subscription
	handlers    map[string][]Handler
}

func NewNATSQueue(url string) (Queue, error) {
	nc, err := nats.Connect(url,
		nats.Name("vuln-platform"),
		nats.ReconnectWait(2),
		nats.MaxReconnects(60),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			log.Printf("[nats] Disconnected: %v", err)
		}),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			log.Printf("[nats] Reconnected")
		}),
	)
	if err != nil {
		return nil, err
	}

	return &natsQueue{
		conn:        nc,
		subscribers: make(map[string]*nats.Subscription),
		handlers:    make(map[string][]Handler),
	}, nil
}

func (q *natsQueue) Publish(ctx context.Context, subject string, data []byte) error {
	return q.conn.Publish(subject, data)
}

func (q *natsQueue) Subscribe(subject string, handler Handler) error {
	q.handlers[subject] = append(q.handlers[subject], handler)

	_, err := q.conn.Subscribe(subject, func(msg *nats.Msg) {
		m := Message{
			ID:      string(msg.Reply),
			Subject: msg.Subject,
			Data:    msg.Data,
		}
		for _, h := range q.handlers[subject] {
			_ = h(context.Background(), m)
		}
	})

	return err
}

func (q *natsQueue) Start(ctx context.Context) error {
	return nil
}

func (q *natsQueue) Stop() {
	if q.conn != nil && !q.conn.IsClosed() {
		q.conn.Close()
	}
}
