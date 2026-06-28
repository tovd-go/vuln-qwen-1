package master

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type Scheduler struct {
	taskRepo    domain.ScanTaskRepository
	workerRepo  domain.WorkerNodeRepository
	resultChan  chan *TaskResult
	stopChan    chan struct{}
	wg          sync.WaitGroup
	running     bool
	mu          sync.RWMutex
}

type TaskResult struct {
	TaskID     uuid.UUID
	WorkerID   uuid.UUID
	Success    bool
	Results    []domain.ParsedResult
	Error      string
	Duration   time.Duration
}

type ClaimedTask struct {
	Task      *domain.ScanTask
	WorkerID  uuid.UUID
	Timestamp time.Time
}

func NewScheduler(taskRepo domain.ScanTaskRepository, workerRepo domain.WorkerNodeRepository) *Scheduler {
	return &Scheduler{
		taskRepo:   taskRepo,
		workerRepo: workerRepo,
		resultChan: make(chan *TaskResult, 500),
		stopChan:   make(chan struct{}),
	}
}

func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.stopChan = make(chan struct{})
	s.running = true
	s.mu.Unlock()

	s.wg.Add(1)
	go s.resultProcessor(ctx)

	s.wg.Add(1)
	go s.staleRecoveryLoop(ctx)

	log.Println("Scheduler started")
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return
	}

	close(s.stopChan)
	s.wg.Wait()
	s.running = false
	s.stopChan = nil
	log.Println("Scheduler stopped")
}

func (s *Scheduler) resultProcessor(ctx context.Context) {
	defer s.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopChan:
			return
		case result, ok := <-s.resultChan:
			if !ok {
				return
			}
			s.processResult(ctx, result)
		}
	}
}

func (s *Scheduler) SubmitResult(result *TaskResult) {
	select {
	case s.resultChan <- result:
		return
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case s.resultChan <- result:
	case <-ctx.Done():
		log.Printf("Result channel full, dropping result for task %s", result.TaskID)
	}
}

func (s *Scheduler) processResult(ctx context.Context, result *TaskResult) {
	task, err := s.taskRepo.GetByID(ctx, result.TaskID)
	if err != nil {
		log.Printf("Failed to get task %s: %v", result.TaskID, err)
		return
	}

	summary := &domain.ResultSummary{
		AssetsFound: len(result.Results),
		ExecutionTime: result.Duration.Milliseconds(),
	}

	if result.Success {
		summary.VulnsFound = 0
		for _, r := range result.Results {
			summary.VulnsFound += len(r.Vulnerabilities)
			for _, v := range r.Vulnerabilities {
				switch v.Severity {
				case domain.SeverityCritical:
					summary.CriticalCount++
				case domain.SeverityHigh:
					summary.HighCount++
				case domain.SeverityMedium:
					summary.MediumCount++
				case domain.SeverityLow:
					summary.LowCount++
				case domain.SeverityInfo:
					summary.InfoCount++
				}
			}
		}
		task.MarkCompleted(summary)
	} else {
		task.MarkFailed(result.Error)
	}

	if err := s.taskRepo.Update(ctx, task); err != nil {
		log.Printf("Failed to update task %s: %v", task.ID, err)
	}

	log.Printf("Task %s completed with %d assets and %d vulnerabilities",
		task.ID, summary.AssetsFound, summary.VulnsFound)
}

func (s *Scheduler) ClaimTask(ctx context.Context, workerID uuid.UUID, availableTools []string) (*domain.ScanTask, error) {
	task, err := s.taskRepo.ClaimTask(ctx, workerID, availableTools)
	if err != nil {
		return nil, fmt.Errorf("failed to claim task: %w", err)
	}

	if task != nil {
		task.MarkRunning(workerID)
		if err := s.taskRepo.Update(ctx, task); err != nil {
			return nil, fmt.Errorf("failed to update task: %w", err)
		}
		log.Printf("Task %s claimed by worker %s", task.ID, workerID)
	}

	return task, nil
}

func (s *Scheduler) GetStatusWithContext(ctx context.Context) map[string]interface{} {
	pending, _ := s.taskRepo.GetPendingCount(ctx)
	running, _ := s.taskRepo.GetRunningCount(ctx)
	stats, _ := s.workerRepo.GetStats(ctx)

	result := map[string]interface{}{
		"pending_tasks": pending,
		"running_tasks": running,
	}
	if stats != nil {
		result["online_workers"] = stats.Online
		result["busy_workers"] = stats.Busy
		result["total_capacity"] = stats.TotalCapacity
		result["available_capacity"] = stats.TotalCapacity - stats.TotalRunning
	}
	return result
}

func (s *Scheduler) staleRecoveryLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopChan:
			return
		case <-ticker.C:
			s.recoverStaleTasks(ctx)
		}
	}
}

func (s *Scheduler) recoverStaleTasks(ctx context.Context) {
	tasks, _, err := s.taskRepo.List(ctx, domain.ScanTaskFilter{
		Status: ptrStatus(domain.ScanStatusRunning),
		Limit:  100,
	})
	if err != nil {
		return
	}

	staleThreshold := 30 * time.Minute
	now := time.Now()
	for _, task := range tasks {
		if task.StartedAt == nil {
			continue
		}
		elapsed := now.Sub(*task.StartedAt)
		if elapsed < staleThreshold {
			continue
		}

		if task.RetryCount >= domain.MaxRetryCount {
			task.MarkFailed("task timed out after max retries")
			s.taskRepo.Update(ctx, task)
			log.Printf("Task %s permanently failed after %d retries (stale %v)", task.ID, task.RetryCount, elapsed)
			continue
		}

		task.MarkRequeued()
		if err := s.taskRepo.Update(ctx, task); err != nil {
			log.Printf("Failed to requeue stale task %s: %v", task.ID, err)
		} else {
			log.Printf("Requeued stale task %s (retry %d, was running %v)", task.ID, task.RetryCount, elapsed)
		}
	}

	// Also recover failed tasks that haven't exceeded max retry
	failedTasks, _, _ := s.taskRepo.List(ctx, domain.ScanTaskFilter{
		Status: ptrStatus(domain.ScanStatusFailed),
		Limit:  50,
	})
	for _, task := range failedTasks {
		if task.RetryCount >= domain.MaxRetryCount {
			continue
		}
		task.MarkRequeued()
		if err := s.taskRepo.Update(ctx, task); err != nil {
			log.Printf("Failed to retry task %s: %v", task.ID, err)
		} else {
			log.Printf("Retrying failed task %s (attempt %d)", task.ID, task.RetryCount)
		}
	}
}

func ptrStatus(s domain.ScanTaskStatus) *domain.ScanTaskStatus { return &s }
