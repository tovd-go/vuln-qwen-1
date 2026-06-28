package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"vuln-glm-1/internal/cloud"
	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/infrastructure/config"
	"vuln-glm-1/internal/master"
)

type CloudHandler struct {
	cloudClient *cloud.TencentCloudClient
	workerRepo  domain.WorkerNodeRepository
	nodeManager *master.NodeManager
	cmdMgr      *master.CommandManager
	appCfg      AppConfig
}

func NewCloudHandler(
	cloudClient *cloud.TencentCloudClient,
	workerRepo domain.WorkerNodeRepository,
	nodeManager *master.NodeManager,
	cmdMgr *master.CommandManager,
	appCfg AppConfig,
) *CloudHandler {
	return &CloudHandler{
		cloudClient: cloudClient, workerRepo: workerRepo,
		nodeManager: nodeManager, cmdMgr: cmdMgr, appCfg: appCfg,
	}
}

// SetCloudClient allows updating the cloud client after initialization (e.g., after loading persisted config).
func (h *CloudHandler) SetCloudClient(c *cloud.TencentCloudClient) {
	h.cloudClient = c
}

// ---- Cloud Instance Handlers ----

func (h *CloudHandler) ListCloudInstances(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
		return
	}
	instances, err := h.cloudClient.ListInstances(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": instances})
}

func (h *CloudHandler) LaunchCloudWorker(c *gin.Context) {
	var req struct {
		Name         string `json:"name"`
		InstanceType string `json:"instance_type"`
		Count        int    `json:"count"`
		Region       string `json:"region"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.cloudClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "cloud not configured"})
		return
	}
	if h.appCfg.ServerURL == "" || h.appCfg.WorkerSecret == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "worker server_url or secret not configured"})
		return
	}

	maxTasks := 5
	instances := make([]interface{}, 0)
	count := req.Count
	if count <= 0 {
		count = 1
	}
	if count > 10 {
		count = 10
	}

	for i := 0; i < count; i++ {
		name := req.Name
		if count > 1 {
			name = fmt.Sprintf("%s-%d", req.Name, i+1)
		}

		var instance *cloud.CloudInstance
		var err error
		if req.Region != "" && req.Region != h.cloudClient.GetConfig().Region {
			instance, err = h.cloudClient.LaunchWorkerInRegion(
				c.Request.Context(), req.Region, name, req.InstanceType,
				h.appCfg.ServerURL, h.appCfg.WorkerSecret, maxTasks,
			)
		} else {
			instance, err = h.cloudClient.LaunchWorker(
				c.Request.Context(), name, req.InstanceType,
				h.appCfg.ServerURL, h.appCfg.WorkerSecret, maxTasks,
			)
		}
		if err != nil {
			if len(instances) == 0 {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			break
		}
		instances = append(instances, instance)
	}

	c.JSON(http.StatusOK, gin.H{"data": instances, "count": len(instances)})
}

func (h *CloudHandler) TerminateCloudInstance(c *gin.Context) {
	instanceID := c.Param("id")
	if instanceID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "instance id required"})
		return
	}
	if h.cloudClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "cloud not configured"})
		return
	}
	if err := h.cloudClient.TerminateInstance(c.Request.Context(), instanceID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "terminated"})
}

func (h *CloudHandler) GetCloudConfig(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusOK, gin.H{"configured": false})
		return
	}
	cfg := h.cloudClient.GetConfig()
	mask := func(s string) string {
		if len(s) <= 8 {
			return "****"
		}
		return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
	}
	c.JSON(http.StatusOK, gin.H{
		"configured":    true,
		"secret_id":     mask(cfg.SecretID),
		"secret_key":    mask(cfg.SecretKey),
		"region":        cfg.Region,
		"zone":          cfg.Zone,
		"image_id":      cfg.ImageID,
		"instance_type": cfg.InstanceType,
		"vpc_id":        cfg.VPCID,
		"subnet_id":     cfg.SubnetID,
	})
}

func (h *CloudHandler) UpdateCloudConfig(c *gin.Context) {
	var req struct {
		SecretID     string `json:"secret_id"`
		SecretKey    string `json:"secret_key"`
		Region       string `json:"region"`
		Zone         string `json:"zone"`
		ImageID      string `json:"image_id"`
		InstanceType string `json:"instance_type"`
		VPCID        string `json:"vpc_id"`
		SubnetID     string `json:"subnet_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.SecretID == "" || req.SecretKey == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "secret_id and secret_key are required"})
		return
	}

	// Build new config from current + overrides
	curCfg := config.TencentConfig{}
	if h.cloudClient != nil {
		curCfg = h.cloudClient.GetConfig()
	}

	// If credentials are masked (contain ***), use current stored credentials
	if strings.Contains(req.SecretID, "***") {
		req.SecretID = curCfg.SecretID
	}
	if strings.Contains(req.SecretKey, "***") {
		req.SecretKey = curCfg.SecretKey
	}

	newCfg := config.TencentConfig{
		SecretID:     req.SecretID,
		SecretKey:    req.SecretKey,
		Region:       coalesce(req.Region, curCfg.Region, "ap-guangzhou"),
		Zone:         coalesce(req.Zone, curCfg.Zone, "ap-guangzhou-6"),
		ImageID:      coalesce(req.ImageID, curCfg.ImageID, ""),
		InstanceType: coalesce(req.InstanceType, curCfg.InstanceType, "SA2.MEDIUM4"),
		VPCID:        coalesce(req.VPCID, curCfg.VPCID),
		SubnetID:     coalesce(req.SubnetID, curCfg.SubnetID),
	}

	// Persist cloud config to file first (always save)
	h.persistCloudConfig(newCfg)

	// Then try to apply in memory
	if h.cloudClient == nil {
		cc, err := cloud.NewTencentCloudClient(newCfg)
		if err != nil {
			c.JSON(http.StatusOK, gin.H{"message": "config saved but cloud client init failed: " + err.Error()})
			return
		}
		h.cloudClient = cc
	} else {
		if err := h.cloudClient.UpdateCredentials(newCfg); err != nil {
			c.JSON(http.StatusOK, gin.H{"message": "config saved but credential verification failed: " + err.Error()})
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "cloud config updated"})
}

func (h *CloudHandler) ListCloudRegions(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	regions, err := h.cloudClient.ListRegions(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, regions)
}

func (h *CloudHandler) ListCloudZones(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	region := c.Query("region")
	instanceType := c.Query("instance_type")
	if region == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "region is required"})
		return
	}
	zones, err := h.cloudClient.ListZones(c.Request.Context(), region, instanceType)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, zones)
}

func (h *CloudHandler) ListCloudInstanceTypes(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	region := c.Query("region")
	zone := c.Query("zone")
	types, err := h.cloudClient.ListInstanceTypes(c.Request.Context(), region, zone)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, types)
}

func (h *CloudHandler) ListCloudImages(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	region := c.Query("region")
	images, err := h.cloudClient.ListImages(c.Request.Context(), region)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, images)
}

func (h *CloudHandler) ListCloudVPCs(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	region := c.Query("region")
	vpcs, err := h.cloudClient.ListVPCs(c.Request.Context(), region)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, vpcs)
}

func (h *CloudHandler) ListCloudSubnets(c *gin.Context) {
	if h.cloudClient == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cloud not configured"})
		return
	}
	region := c.Query("region")
	vpcID := c.Query("vpc_id")
	subnets, err := h.cloudClient.ListSubnets(c.Request.Context(), region, vpcID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, subnets)
}

func (h *CloudHandler) persistCloudConfig(cfg config.TencentConfig) {
	path := filepath.Join(h.appCfg.ConfigDir, "cloud.yaml")
	content := fmt.Sprintf(`cloud:
  provider: tencent
  tencent:
    secret_id: %q
    secret_key: %q
    region: %q
    zone: %q
    image_id: %q
    instance_type: %q
    vpc_id: %q
    subnet_id: %q
`, cfg.SecretID, cfg.SecretKey, cfg.Region, cfg.Zone, cfg.ImageID, cfg.InstanceType, cfg.VPCID, cfg.SubnetID)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		log.Printf("[config] Failed to persist cloud config: %v", err)
	} else {
		log.Printf("[config] Cloud config saved to %s", path)
	}
}

func (h *CloudHandler) LoadPersistedCloudConfig() *config.TencentConfig {
	path := filepath.Join(h.appCfg.ConfigDir, "cloud.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var wrapper struct {
		Cloud struct {
			Tencent config.TencentConfig `yaml:"tencent"`
		} `yaml:"cloud"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err != nil {
		log.Printf("[config] Failed to parse cloud config: %v", err)
		return nil
	}
	return &wrapper.Cloud.Tencent
}

// ---- Batch Command Execution ----

func (h *CloudHandler) BatchExecCommand(c *gin.Context) {
	var req struct {
		NodeIDs []string `json:"node_ids"`
		All     bool     `json:"all"`
		Command string   `json:"command" binding:"required"`
		Timeout int      `json:"timeout"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Timeout <= 0 {
		req.Timeout = 30
	}

	ctx := c.Request.Context()
	nodes, err := h.resolveNodes(ctx, req.NodeIDs, req.All)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if len(nodes) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no worker nodes selected"})
		return
	}

	nodeIDs := make([]uuid.UUID, len(nodes))
	nodeNames := make(map[uuid.UUID]string)
	for i, n := range nodes {
		nodeIDs[i] = n.ID
		nodeNames[n.ID] = n.Name
	}

	batch := h.cmdMgr.SubmitCommand(nodeIDs, nodeNames, req.Command, req.Timeout)
	c.JSON(http.StatusOK, gin.H{
		"batch_id":   batch.ID,
		"node_count": batch.NodeCount,
		"command":    batch.Command,
	})
}

func (h *CloudHandler) GetCommandResult(c *gin.Context) {
	batchID := c.Param("id")
	batch := h.cmdMgr.GetResult(batchID)
	if batch == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "batch not found"})
		return
	}
	c.JSON(http.StatusOK, batch)
}

// ---- Worker Command Polling ----

func (h *CloudHandler) WorkerPollCommand(c *gin.Context) {
	nodeIDStr := c.Query("node_id")
	if nodeIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id required"})
		return
	}
	nodeID, err := uuid.Parse(nodeIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid node_id"})
		return
	}
	cmd := h.cmdMgr.PollCommand(nodeID)
	if cmd == nil {
		c.Status(http.StatusNoContent)
		return
	}
	c.JSON(http.StatusOK, cmd)
}

func (h *CloudHandler) WorkerCommandResult(c *gin.Context) {
	cmdID := c.Param("id")
	var req struct {
		NodeID string `json:"node_id" binding:"required"`
		Output string `json:"output"`
		Error  string `json:"error"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	nodeID, _ := uuid.Parse(req.NodeID)
	h.cmdMgr.SubmitResult(cmdID, nodeID, req.Output, req.Error)
	c.JSON(http.StatusOK, gin.H{"message": "result received"})
}

func (h *CloudHandler) resolveNodes(ctx context.Context, nodeIDStrs []string, all bool) ([]*domain.WorkerNode, error) {
	if all {
		nodes, err := h.nodeManager.GetOnlineNodes(ctx)
		if err != nil {
			return nil, err
		}
		return nodes, nil
	}
	var nodes []*domain.WorkerNode
	for _, idStr := range nodeIDStrs {
		id, err := uuid.Parse(idStr)
		if err != nil {
			continue
		}
		node, err := h.nodeManager.GetNode(ctx, id)
		if err != nil || node == nil {
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

// ---- Destroy Cloud Worker ----

func (h *CloudHandler) DestroyCloudWorker(c *gin.Context) {
	instanceID := c.Param("id")
	if instanceID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "instance id required"})
		return
	}

	ctx := c.Request.Context()

	// Find and deregister the worker node by instance_id
	workers, _, _ := h.workerRepo.List(ctx, domain.WorkerNodeFilter{Limit: 1000})
	for _, w := range workers {
		if w.InstanceID == instanceID {
			h.nodeManager.Deregister(ctx, w.ID)
			break
		}
	}

	// Terminate cloud instance
	if h.cloudClient != nil {
		if err := h.cloudClient.TerminateInstance(ctx, instanceID); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "worker destroyed", "instance_id": instanceID})
}

func (h *CloudHandler) DestroyCloudWorkersBatch(c *gin.Context) {
	var req struct {
		InstanceIDs []string `json:"instance_ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	workers, _, _ := h.workerRepo.List(ctx, domain.WorkerNodeFilter{Limit: 1000})

	destroyed := 0
	failed := 0
	for _, instanceID := range req.InstanceIDs {
		for _, w := range workers {
			if w.InstanceID == instanceID {
				h.nodeManager.Deregister(ctx, w.ID)
				break
			}
		}
		if h.cloudClient != nil {
			if err := h.cloudClient.TerminateInstance(ctx, instanceID); err != nil {
				failed++
				continue
			}
		}
		destroyed++
	}

	c.JSON(http.StatusOK, gin.H{
		"destroyed": destroyed,
		"failed":    failed,
		"total":     len(req.InstanceIDs),
	})
}
