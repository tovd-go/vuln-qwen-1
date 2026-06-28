package otel

import (
	"context"
	"log"
	"net/http"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	meter       metric.Meter
	mu          sync.Mutex
	initialized bool

	HttpTotalRequests  metric.Int64Counter
	HttpDuration       metric.Float64Histogram
	ScanTotal          metric.Int64Counter
	ToolExecDuration   metric.Float64Histogram
	ActiveWorkers      metric.Int64ObservableGauge
	ActiveTasks        metric.Int64ObservableGauge
)

func Init(serviceName string) error {
	mu.Lock()
	defer mu.Unlock()

	if initialized {
		return nil
	}

	res, err := resource.New(context.Background(),
		resource.WithAttributes(semconv.ServiceNameKey.String(serviceName)),
		resource.WithHost(),
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return err
	}

	promExporter, err = prometheus.New()
	if err != nil {
		return err
	}

	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(promExporter),
		sdkmetric.WithResource(res),
	)
	otel.SetMeterProvider(provider)

	meter = provider.Meter(serviceName)

	HttpTotalRequests, _ = meter.Int64Counter("http_requests_total", metric.WithDescription("Total HTTP requests"))
	HttpDuration, _ = meter.Float64Histogram("http_request_duration_seconds", metric.WithDescription("HTTP request duration"))
	ScanTotal, _ = meter.Int64Counter("scan_total", metric.WithDescription("Total scan tasks"))
	ToolExecDuration, _ = meter.Float64Histogram("tool_execution_duration_seconds", metric.WithDescription("Tool execution duration"))

	initialized = true
	log.Println("[otel] Prometheus metrics exporter initialized")
	return nil
}

var promExporter *prometheus.Exporter

func Handler() http.HandlerFunc {
	promHandler := promhttp.Handler()
	return func(w http.ResponseWriter, r *http.Request) {
		promHandler.ServeHTTP(w, r)
	}
}

func Shutdown(ctx context.Context) {
	mu.Lock()
	defer mu.Unlock()
	initialized = false
}

func RecordHTTPRequest(ctx context.Context, method, path string, statusCode int) {
	if HttpTotalRequests != nil {
		HttpTotalRequests.Add(ctx, 1,
			metric.WithAttributes(
				semconv.HTTPRequestMethodKey.String(method),
				semconv.URLPathKey.String(path),
				semconv.HTTPResponseStatusCodeKey.Int(statusCode),
			),
		)
	}
}

func RecordScan(ctx context.Context, scanType, toolName string, success bool) {
	if ScanTotal != nil {
		ScanTotal.Add(ctx, 1,
			metric.WithAttributes(
				semconv.ServiceNameKey.String(scanType),
			),
		)
	}
}

func RegisterWorkerMetrics(ctx context.Context, activeWorkerFunc, activeTaskFunc func() int64) {
	if meter == nil {
		return
	}
	ActiveWorkers, _ = meter.Int64ObservableGauge("active_workers", metric.WithDescription("Active worker count"))
	ActiveTasks, _ = meter.Int64ObservableGauge("active_tasks", metric.WithDescription("Running task count"))

	_, _ = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(ActiveWorkers, activeWorkerFunc())
		o.ObserveInt64(ActiveTasks, activeTaskFunc())
		return nil
	}, ActiveWorkers, ActiveTasks)
}
