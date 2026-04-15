package com.leakshield.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.amqp.core.*;
import org.springframework.amqp.rabbit.annotation.EnableRabbit;
import org.springframework.amqp.rabbit.config.SimpleRabbitListenerContainerFactory;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.amqp.support.converter.Jackson2JsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.amqp.core.AcknowledgeMode;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Map;

/**
 * RabbitMQ topology for alert delivery with exponential-backoff retry.
 *
 * Flow:
 *   webhook.immediate.queue → (fail) → retry.30s.queue → retry.2m.queue
 *                                    → retry.10m.queue → retry.1h.queue
 *                                    → webhook.dlq.queue
 *
 * Each retry queue has a TTL; when the message expires it is dead-lettered
 * back to the main exchange for re-delivery.
 */
@Configuration
@EnableRabbit
public class RabbitConfig {

    // Exchange names
    public static final String ALERT_EXCHANGE = "leakshield.alerts";
    public static final String RETRY_EXCHANGE  = "leakshield.alerts.retry";

    // Queue names
    public static final String IMMEDIATE_QUEUE = "webhook.immediate.queue";
    public static final String RETRY_30S_QUEUE = "webhook.retry.30s.queue";
    public static final String RETRY_2M_QUEUE  = "webhook.retry.2m.queue";
    public static final String RETRY_10M_QUEUE = "webhook.retry.10m.queue";
    public static final String RETRY_1H_QUEUE  = "webhook.retry.1h.queue";
    public static final String DLQ             = "webhook.dlq.queue";

    // Routing keys
    public static final String ALERT_ROUTING_KEY = "alert.webhook";
    public static final String DLQ_ROUTING_KEY   = "alert.dead";

    @Bean
    public DirectExchange alertExchange() {
        return new DirectExchange(ALERT_EXCHANGE, true, false);
    }

    @Bean
    public DirectExchange retryExchange() {
        return new DirectExchange(RETRY_EXCHANGE, true, false);
    }

    // Main delivery queue — failures go to retry.30s
    @Bean
    public Queue immediateQueue() {
        return QueueBuilder.durable(IMMEDIATE_QUEUE)
                .withArgument("x-dead-letter-exchange", RETRY_EXCHANGE)
                .withArgument("x-dead-letter-routing-key", RETRY_30S_QUEUE)
                .build();
    }

    @Bean
    public Binding immediateBinding() {
        return BindingBuilder.bind(immediateQueue()).to(alertExchange()).with(ALERT_ROUTING_KEY);
    }

    // 30s retry → back to main exchange
    @Bean
    public Queue retry30sQueue() {
        return retryQueue(RETRY_30S_QUEUE, 30_000, ALERT_ROUTING_KEY);
    }

    @Bean
    public Binding retry30sBinding() {
        return BindingBuilder.bind(retry30sQueue()).to(retryExchange()).with(RETRY_30S_QUEUE);
    }

    // 2m retry
    @Bean
    public Queue retry2mQueue() {
        return retryQueue(RETRY_2M_QUEUE, 120_000, ALERT_ROUTING_KEY);
    }

    @Bean
    public Binding retry2mBinding() {
        return BindingBuilder.bind(retry2mQueue()).to(retryExchange()).with(RETRY_2M_QUEUE);
    }

    // 10m retry
    @Bean
    public Queue retry10mQueue() {
        return retryQueue(RETRY_10M_QUEUE, 600_000, ALERT_ROUTING_KEY);
    }

    @Bean
    public Binding retry10mBinding() {
        return BindingBuilder.bind(retry10mQueue()).to(retryExchange()).with(RETRY_10M_QUEUE);
    }

    // 1h retry → exhausted → DLQ
    @Bean
    public Queue retry1hQueue() {
        return QueueBuilder.durable(RETRY_1H_QUEUE)
                .withArguments(Map.of(
                        "x-message-ttl", 3_600_000,
                        "x-dead-letter-exchange", ALERT_EXCHANGE,
                        "x-dead-letter-routing-key", DLQ_ROUTING_KEY
                ))
                .build();
    }

    @Bean
    public Binding retry1hBinding() {
        return BindingBuilder.bind(retry1hQueue()).to(retryExchange()).with(RETRY_1H_QUEUE);
    }

    // Dead letter queue — permanent failures
    @Bean
    public Queue deadLetterQueue() {
        return QueueBuilder.durable(DLQ).build();
    }

    @Bean
    public Binding dlqBinding() {
        return BindingBuilder.bind(deadLetterQueue()).to(alertExchange()).with(DLQ_ROUTING_KEY);
    }

    @Bean
    public MessageConverter rabbitMessageConverter() {
        return new Jackson2JsonMessageConverter();
    }

    @Bean
    public RabbitTemplate rabbitTemplate(ConnectionFactory connectionFactory, MessageConverter rabbitMessageConverter) {
        RabbitTemplate rabbitTemplate = new RabbitTemplate(connectionFactory);
        rabbitTemplate.setMessageConverter(rabbitMessageConverter);
        return rabbitTemplate;
    }

    @Bean
    public SimpleRabbitListenerContainerFactory rabbitListenerContainerFactory(
            ConnectionFactory connectionFactory,
            MessageConverter rabbitMessageConverter,
            @Value("${leakshield.alert.consumer-concurrency:3}") int concurrency,
            @Value("${leakshield.alert.consumer-max-concurrency:10}") int maxConcurrency
    ) {
        SimpleRabbitListenerContainerFactory factory = new SimpleRabbitListenerContainerFactory();
        factory.setConnectionFactory(connectionFactory);
        factory.setMessageConverter(rabbitMessageConverter);
        factory.setAcknowledgeMode(AcknowledgeMode.MANUAL);
        factory.setDefaultRequeueRejected(false);
        // Allow multiple concurrent alert consumers so webhook delivery does not serialize
        factory.setConcurrentConsumers(concurrency);
        factory.setMaxConcurrentConsumers(maxConcurrency);
        return factory;
    }

    private Queue retryQueue(String name, int ttlMs, String returnRoutingKey) {
        return QueueBuilder.durable(name)
                .withArguments(Map.of(
                        "x-message-ttl", ttlMs,
                        "x-dead-letter-exchange", ALERT_EXCHANGE,
                        "x-dead-letter-routing-key", returnRoutingKey
                ))
                .build();
    }
}
