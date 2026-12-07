package aws

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/antonybholmes/go-sys/log"

	"github.com/antonybholmes/go-sys"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/panjf2000/ants"
)

type (
	SQSStore struct {
		Client       *sqs.Client
		QueueURL     string
		WaitTimeSecs int32 // default wait time for receiving messages
	}

	// Standardized consumer of sqs messages to act as foundation
	// for building specialized SQS consumers like email consumers
	SQSConsumer struct {
		Store   *SQSStore
		pool    *ants.Pool
		backoff *sys.Backoff

		QueueName       string
		Threads         int
		WaitTimeSecs    int
		MaxReceiveCount int
	}
)

// NewSQSStore creates a new instance of SQSStore with the given SQS client and queue URL.
func NewSQSStore(client *sqs.Client, queueURL string) *SQSStore {
	log.Debug().Msgf("Creating SQS store for queue URL: %s", queueURL)
	return &SQSStore{
		Client:       client,
		QueueURL:     queueURL,
		WaitTimeSecs: 10, // default wait time for receiving messages
	}
}

func (s *SQSStore) SetWaitTimeSecs(waitTimeSecs int) {
	s.WaitTimeSecs = int32(waitTimeSecs)
}

func (s *SQSStore) Send(ctx context.Context, payload []byte) error {
	input := &sqs.SendMessageInput{
		QueueUrl:    aws.String(s.QueueURL),
		MessageBody: aws.String(string(payload))}

	if _, err := s.Client.SendMessage(ctx, input); err != nil {
		return fmt.Errorf("send SQS message: %w", err)
	}
	return nil
}

func (s *SQSStore) SendFifo(ctx context.Context,
	id string,
	groupID string,
	payload []byte) error {
	input := &sqs.SendMessageInput{
		QueueUrl:    aws.String(s.QueueURL),
		MessageBody: aws.String(string(payload))}

	if strings.HasSuffix(s.QueueURL, ".fifo") {
		input.MessageGroupId = aws.String(groupID)
		input.MessageDeduplicationId = aws.String(id)
	}

	if _, err := s.Client.SendMessage(ctx, input); err != nil {
		return fmt.Errorf("send SQS message: %w", err)
	}
	return nil
}

// Messages retrieves a batch of messages from the SQS queue.
// The number of messages retrieved is determined by the 'messages' parameter.
func (s *SQSStore) Messages(ctx context.Context, messages int) ([]types.Message, error) {

	// pull as many messages as we have worker threads
	output, err := s.Client.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
		QueueUrl:            aws.String(s.QueueURL),
		MaxNumberOfMessages: int32(messages),
		WaitTimeSeconds:     s.WaitTimeSecs,
		MessageSystemAttributeNames: []types.MessageSystemAttributeName{
			types.MessageSystemAttributeNameApproximateReceiveCount,
		},
	})

	if err != nil {
		return nil, err
	}

	return output.Messages, nil
}

func (s *SQSStore) DeleteMessage(ctx context.Context, message sqstypes.Message) error {
	if _, err := s.Client.DeleteMessage(ctx, &sqs.DeleteMessageInput{
		QueueUrl:      aws.String(s.QueueURL),
		ReceiptHandle: message.ReceiptHandle,
	}); err != nil {
		return fmt.Errorf("delete message %s: %w", *message.MessageId, err)
	}

	return nil
}

// NewSQSConsumer creates a new SQSConsumer with the
// given client, queue URL, thread count, wait time,
// and maximum receive count.
// If maxReceiveCount is greater than 0, messages exceeding that receive count are deleted.
func NewSQSConsumer(sender *SQSStore,
	threads int,
	waitTimeSecs int,
	maxReceiveCount int,
) (*SQSConsumer, error) {

	// cfg, err := config.LoadDefaultConfig(context.Background())

	// if err != nil {
	// 	return nil, fmt.Errorf("unable to load AWS config: %w", err)
	// }

	// client := sqs.NewFromConfig(cfg)

	pool, err := ants.NewPool(threads)

	if err != nil {
		return nil, fmt.Errorf("unable to create worker pool with threads %d: %w", threads, err)
	}

	parsedURL, err := url.Parse(sender.QueueURL)
	if err != nil {
		panic(err)
	}

	return &SQSConsumer{
		Store:           sender,
		QueueName:       path.Base(parsedURL.Path),
		Threads:         threads,
		WaitTimeSecs:    waitTimeSecs, // default wait time, can be adjusted
		pool:            pool,
		backoff:         sys.NewDefaultBackoff(),
		MaxReceiveCount: maxReceiveCount,
	}, nil
}

// Consume starts consuming messages from the SQS queue.
// This is a long-running function that continuously polls the queue for messages.
func (c *SQSConsumer) Consume(ctx context.Context,
	processMessage func(ctx context.Context, message sqstypes.Message) error) {

	log.Debug().Msgf("start sqs %s", c.Store.QueueURL)

	for {
		// pull as many messages as we have worker threads
		messages, err := c.Store.Messages(ctx, c.Threads)

		if err != nil {
			log.Error().Msgf("failed to receive messages: %v", err)
			c.backoff.Sleep()
			continue
		}

		log.Debug().Msgf("received %d SQS messages on %s", len(messages), c.QueueName)

		// process each message individually using the worker pool
		for _, message := range messages {
			submitErr := c.pool.Submit(func() {

				messageID := GetMessageID(message)

				// immediately delete the message from the queue to prevent redelivery while processing
				log.Debug().Msgf("deleting SQS message %s", messageID)
				if err := c.Store.DeleteMessage(ctx, message); err != nil {
					log.Error().Msgf("error deleting SQS message: %v", err)
				}

				if message.Body == nil || message.ReceiptHandle == nil {
					log.Error().Msgf("message %s has no body or receipt handle", messageID)
					return
				}

				receiveCount, err := GetReceiveCount(message)

				if err != nil {
					log.Error().Msgf("error getting receive count for SQS message: %v", err)
					return
				}

				// Delete messages that have exceeded the maximum receive count
				if c.MaxReceiveCount > 0 && receiveCount > c.MaxReceiveCount {
					_ = c.Store.DeleteMessage(ctx, message)

					log.Warn().Msgf("SQS message %s has been received %d times", messageID, receiveCount)
					return
				}

				// Seems like have a message so pass off to the message processor
				err = processMessage(ctx, message)

				if err != nil {
					log.Error().Msgf("error processing SQS message: %v", err)
					return
				}

				log.Debug().Msgf("processed SQS message successfully: %s", messageID)
			})

			if submitErr != nil {
				log.Error().Msgf("failed to submit SQS message: %v", submitErr)
			}
		}
	}
}

func (c *SQSConsumer) Close() {
	c.pool.Release()
}

// GetMessageID returns the ID of the SQS message, or "<unknown>" if it is not set.
func GetReceiveCount(message sqstypes.Message) (int, error) {
	if value, ok := message.Attributes[string(sqstypes.MessageSystemAttributeNameApproximateReceiveCount)]; ok {
		count, err := strconv.Atoi(value)
		if err == nil {
			return count, nil
		}
	}

	return -1, fmt.Errorf("invalid receive count for message %s", GetMessageID(message))
}

func GetMessageID(message sqstypes.Message) string {
	if message.MessageId != nil {
		return *message.MessageId
	}
	return "<unknown>"
}
