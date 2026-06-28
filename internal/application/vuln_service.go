package application

import (
	"context"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type VulnService struct {
	vulnRepo domain.VulnerabilityRepository
}

func NewVulnService(vulnRepo domain.VulnerabilityRepository) *VulnService {
	return &VulnService{vulnRepo: vulnRepo}
}

func (s *VulnService) List(ctx context.Context, tenantID uuid.UUID, filter domain.VulnerabilityFilter) ([]*domain.Vulnerability, int64, error) {
	filter.TenantID = tenantID
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.vulnRepo.List(ctx, filter)
}

func (s *VulnService) GetByID(ctx context.Context, tenantID, id uuid.UUID) (*domain.Vulnerability, error) {
	vuln, err := s.vulnRepo.GetByID(ctx, id)
	if err != nil {
		return nil, domain.ErrNotFound
	}
	if vuln.TenantID != tenantID {
		return nil, domain.ErrForbidden
	}
	return vuln, nil
}

func (s *VulnService) UpdateStatus(ctx context.Context, id uuid.UUID, status domain.VulnerabilityStatus) error {
	return s.vulnRepo.UpdateStatus(ctx, id, status)
}

func (s *VulnService) UpdateStatusWithAuth(ctx context.Context, tenantID, id uuid.UUID, status domain.VulnerabilityStatus) error {
	vuln, err := s.vulnRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if vuln.TenantID != tenantID {
		return domain.ErrForbidden
	}
	return s.vulnRepo.UpdateStatus(ctx, id, status)
}

func (s *VulnService) Delete(ctx context.Context, tenantID, id uuid.UUID) error {
	vuln, err := s.vulnRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if vuln.TenantID != tenantID {
		return domain.ErrForbidden
	}
	return s.vulnRepo.Delete(ctx, id)
}

func (s *VulnService) GetStats(ctx context.Context, tenantID uuid.UUID) (*domain.VulnerabilityStats, error) {
	return s.vulnRepo.GetStats(ctx, tenantID)
}
