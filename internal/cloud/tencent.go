package cloud

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	tcvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
	tvpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/infrastructure/config"
)

// CloudInstance represents a cloud CVM instance in a simplified, API-friendly format.
type CloudInstance struct {
	InstanceID   string `json:"instance_id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	PublicIP     string `json:"public_ip"`
	PrivateIP    string `json:"private_ip"`
	InstanceType string `json:"instance_type"`
	CreatedTime  string `json:"created_time"`
	VpcID        string `json:"vpc_id"`
	SubnetID     string `json:"subnet_id"`
}

type RegionInfo struct {
	Region     string `json:"region"`
	RegionName string `json:"region_name"`
}

type ZoneInfo struct {
	Zone         string `json:"zone"`
	ZoneName     string `json:"zone_name"`
	ZoneState    string `json:"zone_state"`
	InstanceSale string `json:"instance_sale"` // SELL / SOLD_OUT / ""
}

type InstanceTypeConfig struct {
	Type       string `json:"type"`
	TypeName   string `json:"type_name"`
	CPU        int64  `json:"cpu"`
	Memory     int64  `json:"memory"`
	GPU        int64  `json:"gpu"`
	Status     string `json:"status"` // SELL / SOLD_OUT
}

type ImageInfo struct {
	ImageID   string `json:"image_id"`
	ImageName string `json:"image_name"`
	OSName    string `json:"os_name"`
	State     string `json:"state"`
}

type VPCInfo struct {
	VpcID   string `json:"vpc_id"`
	VpcName string `json:"vpc_name"`
	CIDR    string `json:"cidr"`
	Default bool   `json:"is_default"`
}

type SubnetInfo struct {
	SubnetID   string `json:"subnet_id"`
	SubnetName string `json:"subnet_name"`
	CIDR       string `json:"cidr"`
	Zone       string `json:"zone"`
	IsDefault  bool   `json:"is_default"`
}

type TencentCloudClient struct {
	mu     sync.RWMutex
	cfg    config.TencentConfig
	client *tcvm.Client
}

type AutoScaler struct {
	cloud        *TencentCloudClient
	workerRepo   domain.WorkerNodeRepository
	taskRepo     domain.ScanTaskRepository
	cfg          config.AutoScaleConfig
	serverURL    string
	workerSecret string
	stopChan     chan struct{}
	running      bool
}

func NewTencentCloudClient(cfg config.TencentConfig) (*TencentCloudClient, error) {
	credential := common.NewCredential(cfg.SecretID, cfg.SecretKey)

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"

	client, err := tcvm.NewClient(credential, cfg.Region, cpf)
	if err != nil {
		return nil, fmt.Errorf("failed to create Tencent Cloud client: %w", err)
	}

	// Auto-detect zone if not explicitly set
	if cfg.Zone == "" {
		zone, err := pickZoneForInstanceType(client, cfg.InstanceType)
		if err != nil {
			return nil, fmt.Errorf("failed to auto-detect zone: %w", err)
		}
		log.Printf("[Cloud] Auto-detected zone: %s (region: %s, type: %s)", zone, cfg.Region, cfg.InstanceType)
		cfg.Zone = zone
	}

	// Auto-detect image if not set or is placeholder
	if cfg.ImageID == "" || cfg.ImageID == "img-xxx" {
		img, err := pickPublicImage(client, "Ubuntu", "22.04")
		if err != nil {
			log.Printf("[Cloud] Warning: auto-detect image failed: %v", err)
		} else {
			log.Printf("[Cloud] Auto-detected image: %s", img)
			cfg.ImageID = img
		}
	}

	return &TencentCloudClient{
		cfg:    cfg,
		client: client,
	}, nil
}

// pickZoneForInstanceType finds a zone that sells the specified instance type.
func pickZoneForInstanceType(client *tcvm.Client, instanceType string) (string, error) {
	req := tcvm.NewDescribeZoneInstanceConfigInfosRequest()
	resp, err := client.DescribeZoneInstanceConfigInfos(req)
	if err != nil {
		return "", fmt.Errorf("describe zone configs failed: %w", err)
	}

	zones := []string{}
	for _, item := range resp.Response.InstanceTypeQuotaSet {
		if item.InstanceType == nil || item.Zone == nil || item.Status == nil {
			continue
		}
		if *item.InstanceType == instanceType && *item.Status == "SELL" {
			zones = append(zones, *item.Zone)
		}
	}
	if len(zones) == 0 {
		return "", fmt.Errorf("no zone sells instance type %s", instanceType)
	}

	// Deduplicate
	seen := map[string]bool{}
	unique := []string{}
	for _, z := range zones {
		if !seen[z] {
			seen[z] = true
			unique = append(unique, z)
		}
	}
	return unique[0], nil
}

// pickPublicImage queries public images and returns the ID of the best match.
func pickPublicImage(client *tcvm.Client, osFamily, osVersion string) (string, error) {
	req := tcvm.NewDescribeImagesRequest()
	req.Filters = []*tcvm.Filter{
		{Name: common.StringPtr("image-type"), Values: common.StringPtrs([]string{"PUBLIC_IMAGE"})},
	}
	req.Limit = common.Uint64Ptr(100)

	resp, err := client.DescribeImages(req)
	if err != nil {
		return "", fmt.Errorf("describe images failed: %w", err)
	}

	// Prefer exact match: Ubuntu 22.04, then any Ubuntu, then first public image
	var fallback *string
	for _, img := range resp.Response.ImageSet {
		name := ""
		if img.ImageName != nil {
			name = *img.ImageName
		}
		if strings.Contains(strings.ToLower(name), strings.ToLower(osFamily)) &&
			strings.Contains(name, osVersion) {
			return *img.ImageId, nil
		}
		if strings.Contains(strings.ToLower(name), strings.ToLower(osFamily)) && fallback == nil {
			fallback = img.ImageId
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	if len(resp.Response.ImageSet) > 0 && resp.Response.ImageSet[0].ImageId != nil {
		return *resp.Response.ImageSet[0].ImageId, nil
	}
	return "", fmt.Errorf("no public images found")
}

// findAllAvailableZones returns all zones that sell the given instance type.
func findAllAvailableZones(client *tcvm.Client, instanceType string) ([]string, error) {
	req := tcvm.NewDescribeZoneInstanceConfigInfosRequest()
	resp, err := client.DescribeZoneInstanceConfigInfos(req)
	if err != nil {
		return nil, fmt.Errorf("describe zone configs failed: %w", err)
	}

	seen := map[string]bool{}
	var zones []string
	for _, item := range resp.Response.InstanceTypeQuotaSet {
		if item.InstanceType == nil || item.Zone == nil || item.Status == nil {
			continue
		}
		if *item.InstanceType == instanceType && *item.Status == "SELL" && !seen[*item.Zone] {
			seen[*item.Zone] = true
			zones = append(zones, *item.Zone)
		}
	}
	return zones, nil
}

// getZoneFallbackList returns an ordered zone list: configured zone first, then all other available zones.
func (c *TencentCloudClient) getZoneFallbackList(instanceType string) []string {
	allZones, err := findAllAvailableZones(c.client, instanceType)
	if err != nil {
		log.Printf("[Cloud] Failed to query available zones: %v", err)
		if c.cfg.Zone != "" {
			return []string{c.cfg.Zone}
		}
		return nil
	}

	if c.cfg.Zone == "" {
		return allZones
	}

	// Put configured zone first, then the rest
	ordered := []string{c.cfg.Zone}
	for _, z := range allZones {
		if z != c.cfg.Zone {
			ordered = append(ordered, z)
		}
	}
	return ordered
}

// ListRegions returns all available regions for the configured credentials.
func (c *TencentCloudClient) ListRegions(ctx context.Context) ([]RegionInfo, error) {
	c.mu.RLock()
	client := c.client
	c.mu.RUnlock()

	req := tcvm.NewDescribeRegionsRequest()
	resp, err := client.DescribeRegions(req)
	if err != nil {
		return nil, fmt.Errorf("describe regions failed: %w", err)
	}

	var regions []RegionInfo
	for _, r := range resp.Response.RegionSet {
		if r.Region == nil || r.RegionState == nil || *r.RegionState != "AVAILABLE" {
			continue
		}
		name := ""
		if r.RegionName != nil {
			name = *r.RegionName
		}
		regions = append(regions, RegionInfo{
			Region:     *r.Region,
			RegionName: name,
		})
	}
	return regions, nil
}

// ListZones returns all zones in the given region. If instanceType is provided, each zone
// is annotated with the sale status for that instance type.
func (c *TencentCloudClient) ListZones(ctx context.Context, region, instanceType string) ([]ZoneInfo, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"
	client, err := tcvm.NewClient(credential, region, cpf)
	if err != nil {
		return nil, fmt.Errorf("create client for region %s failed: %w", region, err)
	}

	req := tcvm.NewDescribeZonesRequest()
	resp, err := client.DescribeZones(req)
	if err != nil {
		return nil, fmt.Errorf("describe zones failed: %w", err)
	}

	// Build sale status map if instanceType is specified
	saleMap := map[string]string{}
	if instanceType != "" {
		zones, err := findAllAvailableZones(client, instanceType)
		if err != nil {
			log.Printf("[Cloud] Warning: failed to get instance sale status: %v", err)
		}
		saleSet := map[string]bool{}
		for _, z := range zones {
			saleSet[z] = true
		}
		// Check all zones from DescribeZones
		for _, z := range resp.Response.ZoneSet {
			if z.Zone == nil {
				continue
			}
			if saleSet[*z.Zone] {
				saleMap[*z.Zone] = "SELL"
			} else {
				saleMap[*z.Zone] = "SOLD_OUT"
			}
		}
	}

	result := make([]ZoneInfo, 0)
	for _, z := range resp.Response.ZoneSet {
		if z.Zone == nil {
			continue
		}
		name := ""
		if z.ZoneName != nil {
			name = *z.ZoneName
		}
		state := ""
		if z.ZoneState != nil {
			state = *z.ZoneState
		}
		result = append(result, ZoneInfo{
			Zone:         *z.Zone,
			ZoneName:     name,
			ZoneState:    state,
			InstanceSale: saleMap[*z.Zone],
		})
	}
	return result, nil
}

// ListInstances lists all CVM instances in the configured region.
func (c *TencentCloudClient) ListInstances(ctx context.Context) ([]CloudInstance, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	request := tcvm.NewDescribeInstancesRequest()
	request.Offset = common.Int64Ptr(0)
	request.Limit = common.Int64Ptr(100)

	response, err := c.client.DescribeInstances(request)
	if err != nil {
		return nil, fmt.Errorf("failed to list instances: %w", err)
	}

	instances := make([]CloudInstance, 0, len(response.Response.InstanceSet))
	for _, inst := range response.Response.InstanceSet {
		instances = append(instances, cvmInstanceToCloud(inst))
	}

	return instances, nil
}

// LaunchWorkerInRegion launches a worker in a specific region (different from the configured default).
func (c *TencentCloudClient) LaunchWorkerInRegion(ctx context.Context, region, name, instanceType, masterURL, workerSecret string, maxTasks int) (*CloudInstance, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"
	client, err := tcvm.NewClient(credential, region, cpf)
	if err != nil {
		return nil, fmt.Errorf("create client for region %s failed: %w", region, err)
	}

	if instanceType == "" {
		instanceType = c.cfg.InstanceType
	}
	if name == "" {
		name = fmt.Sprintf("worker-%s", uuid.New().String()[:8])
	}
	if maxTasks <= 0 {
		maxTasks = 5
	}

	userData := buildWorkerUserData(name, masterURL, workerSecret, maxTasks)

	zones, err := findAllAvailableZones(client, instanceType)
	if err != nil || len(zones) == 0 {
		return nil, fmt.Errorf("no available zones in region %s for type %s", region, instanceType)
	}

	for _, zone := range zones {
		request := tcvm.NewRunInstancesRequest()
		request.InstanceType = common.StringPtr(instanceType)
		request.ImageId = common.StringPtr(c.cfg.ImageID)
		request.Placement = &tcvm.Placement{Zone: common.StringPtr(zone)}
		request.InstanceCount = common.Int64Ptr(1)
		if c.cfg.VPCID != "" && c.cfg.SubnetID != "" {
			request.VirtualPrivateCloud = &tcvm.VirtualPrivateCloud{
				VpcId:    common.StringPtr(c.cfg.VPCID),
				SubnetId: common.StringPtr(c.cfg.SubnetID),
			}
		}
		request.InternetAccessible = &tcvm.InternetAccessible{
			InternetChargeType:      common.StringPtr("TRAFFIC_POSTPAID_BY_HOUR"),
			InternetMaxBandwidthOut: common.Int64Ptr(10),
			PublicIpAssigned:        common.BoolPtr(true),
		}
		request.InstanceName = common.StringPtr(name)
		request.LoginSettings = &tcvm.LoginSettings{Password: common.StringPtr("VulnWorker@2024")}
		request.SystemDisk = &tcvm.SystemDisk{DiskType: common.StringPtr("CLOUD_PREMIUM"), DiskSize: common.Int64Ptr(50)}
		request.UserData = common.StringPtr(base64.StdEncoding.EncodeToString([]byte(userData)))

		response, err := client.RunInstances(request)
		if err != nil {
			log.Printf("[Cloud] Region %s zone %s failed: %v, trying next...", region, zone, err)
			continue
		}
		if len(response.Response.InstanceIdSet) == 0 {
			continue
		}
		instanceID := *response.Response.InstanceIdSet[0]
		log.Printf("[Cloud] Instance launched in region %s zone %s: %s", region, zone, instanceID)
		return &CloudInstance{
			InstanceID:   instanceID,
			Name:         name,
			Status:       "PENDING",
			InstanceType: instanceType,
			VpcID:        c.cfg.VPCID,
			SubnetID:     c.cfg.SubnetID,
		}, nil
	}

	return nil, fmt.Errorf("all zones failed in region %s for instance type %s", region, instanceType)
}

// LaunchWorker launches a new spot instance with auto-provisioned worker agent.
// It returns the newly created CloudInstance details.
func (c *TencentCloudClient) LaunchWorker(ctx context.Context, name, instanceType, masterURL, workerSecret string, maxTasks int) (*CloudInstance, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if instanceType == "" {
		instanceType = c.cfg.InstanceType
	}
	if name == "" {
		name = fmt.Sprintf("worker-%s", uuid.New().String()[:8])
	}
	if maxTasks <= 0 {
		maxTasks = 5
	}

	userData := buildWorkerUserData(name, masterURL, workerSecret, maxTasks)

	zones := c.getZoneFallbackList(instanceType)
	if len(zones) == 0 {
		return nil, fmt.Errorf("no available zones for instance type %s", instanceType)
	}

	var instanceID string
	for _, zone := range zones {
		request := tcvm.NewRunInstancesRequest()
		request.InstanceType = common.StringPtr(instanceType)
		request.ImageId = common.StringPtr(c.cfg.ImageID)
		request.Placement = &tcvm.Placement{
			Zone: common.StringPtr(zone),
		}
		request.InstanceCount = common.Int64Ptr(1)
		if c.cfg.VPCID != "" && c.cfg.SubnetID != "" {
			request.VirtualPrivateCloud = &tcvm.VirtualPrivateCloud{
				VpcId:    common.StringPtr(c.cfg.VPCID),
				SubnetId: common.StringPtr(c.cfg.SubnetID),
			}
		}
		request.InternetAccessible = &tcvm.InternetAccessible{
			InternetChargeType:      common.StringPtr("TRAFFIC_POSTPAID_BY_HOUR"),
			InternetMaxBandwidthOut: common.Int64Ptr(10),
			PublicIpAssigned:        common.BoolPtr(true),
		}
		request.InstanceName = common.StringPtr(name)
		request.LoginSettings = &tcvm.LoginSettings{
			Password: common.StringPtr("VulnWorker@2024"),
		}
		request.SystemDisk = &tcvm.SystemDisk{
			DiskType: common.StringPtr("CLOUD_PREMIUM"),
			DiskSize: common.Int64Ptr(50),
		}
		request.UserData = common.StringPtr(base64.StdEncoding.EncodeToString([]byte(userData)))

		response, err := c.client.RunInstances(request)
		if err != nil {
			log.Printf("[Cloud] Zone %s failed: %v, trying next...", zone, err)
			if _, ok := err.(*errors.TencentCloudSDKError); ok {
				continue
			}
			return nil, fmt.Errorf("failed to launch instance: %w", err)
		}

		if len(response.Response.InstanceIdSet) == 0 {
			log.Printf("[Cloud] Zone %s returned no instance ID, trying next...", zone)
			continue
		}

		instanceID = *response.Response.InstanceIdSet[0]
		log.Printf("[Cloud] Instance launched in zone %s: %s", zone, instanceID)
		break
	}

	if instanceID == "" {
		return nil, fmt.Errorf("all zones failed for instance type %s (tried %d zones)", instanceType, len(zones))
	}

	// Poll briefly to allow the instance to become visible via DescribeInstances.
	var instance *CloudInstance
	for i := 0; i < 6; i++ {
		time.Sleep(2 * time.Second)
		instance, _ = c.GetInstanceStatus(ctx, instanceID)
		if instance != nil {
			break
		}
	}
	if instance == nil {
		// Return a minimal record even if describe hasn't caught up yet.
		instance = &CloudInstance{
			InstanceID:   instanceID,
			Name:         name,
			Status:       "PENDING",
			InstanceType: instanceType,
			VpcID:        c.cfg.VPCID,
			SubnetID:     c.cfg.SubnetID,
		}
	}

	return instance, nil
}

// TerminateInstance terminates a CVM instance by its instance ID.
func (c *TencentCloudClient) TerminateInstance(ctx context.Context, instanceID string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	request := tcvm.NewTerminateInstancesRequest()
	request.InstanceIds = common.StringPtrs([]string{instanceID})

	_, err := c.client.TerminateInstances(request)
	if err != nil {
		return fmt.Errorf("failed to terminate instance %s: %w", instanceID, err)
	}
	return nil
}

// GetInstanceStatus retrieves details for a single CVM instance.
func (c *TencentCloudClient) GetInstanceStatus(ctx context.Context, instanceID string) (*CloudInstance, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	request := tcvm.NewDescribeInstancesRequest()
	request.InstanceIds = common.StringPtrs([]string{instanceID})

	response, err := c.client.DescribeInstances(request)
	if err != nil {
		return nil, fmt.Errorf("failed to describe instance %s: %w", instanceID, err)
	}

	if len(response.Response.InstanceSet) == 0 {
		return nil, fmt.Errorf("instance %s not found", instanceID)
	}

	inst := cvmInstanceToCloud(response.Response.InstanceSet[0])
	return &inst, nil
}

func (c *TencentCloudClient) GetConfig() config.TencentConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *TencentCloudClient) UpdateCredentials(newCfg config.TencentConfig) error {
	credential := common.NewCredential(newCfg.SecretID, newCfg.SecretKey)
	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"

	newClient, err := tcvm.NewClient(credential, newCfg.Region, cpf)
	if err != nil {
		return fmt.Errorf("failed to create Tencent Cloud client: %w", err)
	}

	// Verify credentials by listing 1 instance
	req := tcvm.NewDescribeInstancesRequest()
	req.Limit = common.Int64Ptr(1)
	if _, err := newClient.DescribeInstances(req); err != nil {
		if _, ok := err.(*errors.TencentCloudSDKError); ok {
			return fmt.Errorf("credential verification failed: %v", err)
		}
		// Non-auth errors (network, etc.) are acceptable — still apply
		log.Printf("[Cloud] Verify call non-auth error (applying anyway): %v", err)
	}

	if newCfg.Zone == "" {
		if zone, err := pickZoneForInstanceType(newClient, newCfg.InstanceType); err == nil {
			newCfg.Zone = zone
		}
	}

	c.mu.Lock()
	c.cfg = newCfg
	c.client = newClient
	c.mu.Unlock()

	log.Printf("[Cloud] Credentials updated: region=%s zone=%s", newCfg.Region, newCfg.Zone)
	return nil
}

func cvmInstanceToCloud(inst *tcvm.Instance) CloudInstance {
	publicIP := ""
	if len(inst.PublicIpAddresses) > 0 {
		publicIP = *inst.PublicIpAddresses[0]
	}
	privateIP := ""
	if len(inst.PrivateIpAddresses) > 0 {
		privateIP = *inst.PrivateIpAddresses[0]
	}
	vpcID := ""
	if inst.VirtualPrivateCloud != nil && inst.VirtualPrivateCloud.VpcId != nil {
		vpcID = *inst.VirtualPrivateCloud.VpcId
	}
	subnetID := ""
	if inst.VirtualPrivateCloud != nil && inst.VirtualPrivateCloud.SubnetId != nil {
		subnetID = *inst.VirtualPrivateCloud.SubnetId
	}
	createdTime := ""
	if inst.CreatedTime != nil {
		createdTime = *inst.CreatedTime
	}
	instanceName := ""
	if inst.InstanceName != nil {
		instanceName = *inst.InstanceName
	}
	instanceType := ""
	if inst.InstanceType != nil {
		instanceType = *inst.InstanceType
	}
	InstanceState := ""
	if inst.InstanceState != nil {
		InstanceState = *inst.InstanceState
	}

	return CloudInstance{
		InstanceID:   *inst.InstanceId,
		Name:         instanceName,
		Status:       InstanceState,
		PublicIP:     publicIP,
		PrivateIP:    privateIP,
		InstanceType: instanceType,
		CreatedTime:  createdTime,
		VpcID:        vpcID,
		SubnetID:     subnetID,
	}
}

func NewAutoScaler(
	cloud *TencentCloudClient,
	workerRepo domain.WorkerNodeRepository,
	taskRepo domain.ScanTaskRepository,
	cfg config.AutoScaleConfig,
	serverURL string,
	workerSecret string,
) *AutoScaler {
	return &AutoScaler{
		cloud:        cloud,
		workerRepo:   workerRepo,
		taskRepo:     taskRepo,
		cfg:          cfg,
		serverURL:    serverURL,
		workerSecret: workerSecret,
		stopChan:     make(chan struct{}),
	}
}

func (c *TencentCloudClient) CreateWorkerInstance(ctx context.Context, name string, masterURL, workerSecret string, maxTasks int) (*tcvm.Instance, error) {
	cloudInst, err := c.LaunchWorker(ctx, name, c.cfg.InstanceType, masterURL, workerSecret, maxTasks)
	if err != nil {
		return nil, err
	}

	instance, err := c.DescribeInstance(ctx, cloudInst.InstanceID)
	if err != nil {
		return nil, err
	}

	return instance, nil
}

func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// buildWorkerUserData generates a cloud-init script that downloads the worker binary
// and tools from the master server, then starts the worker service.
func buildWorkerUserData(name, masterURL, workerSecret string, maxTasks int) string {
	return fmt.Sprintf(`#!/bin/bash
set -e
exec > >(tee /var/log/vuln-bootstrap.log) 2>&1
echo "[vuln-bootstrap] Starting worker setup..."

MASTER=%s
SECRET=%s
NAME=%s
MAXTASKS=%d

# --- Download worker binary ---
echo "[vuln-bootstrap] Downloading worker binary..."
mkdir -p /opt/tools /tmp/vuln-worker /etc/vuln-worker
curl -fsSL "$MASTER/downloads/worker/amd64" -o /opt/vuln-platform/vuln-worker
chmod +x /opt/vuln-platform/vuln-worker
cp /opt/vuln-platform/vuln-worker /usr/local/bin/vuln-worker
echo "[vuln-bootstrap] Worker binary downloaded."

# --- Download tools (skip if already present in /opt/tools from image) ---
for tool in fscan xray afrog; do
  if [ -x "/opt/tools/$tool" ]; then
    echo "[vuln-bootstrap] Tool $tool already exists, skipping download."
    continue
  fi
  echo "[vuln-bootstrap] Downloading $tool..."
  curl -fsSL "$MASTER/downloads/tools/$tool" -o /opt/tools/$tool || echo "[warn] Failed to download $tool"
  chmod +x /opt/tools/$tool 2>/dev/null || true
done
echo "[vuln-bootstrap] Tools ready."

# --- Write worker config ---
cat > /etc/vuln-worker/config.yaml << WORKERCFG
worker:
  name: "$NAME"
  secret: "$SECRET"
  server_url: "$MASTER"
  max_concurrent: $MAXTASKS
  heartbeat_interval: 30s
  task_poll_interval: 10s
  tools_dir: "/opt/tools"
  work_dir: "/tmp/vuln-worker"
  server_url_file: "/etc/vuln-worker/server_url"
WORKERCFG

echo "$MASTER" > /etc/vuln-worker/server_url

echo "[vuln-bootstrap] Config written."

# --- Create systemd service ---
cat > /etc/systemd/system/vuln-worker.service << EOF
[Unit]
Description=Vuln Platform Worker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/vuln-platform/vuln-worker -config /etc/vuln-worker/config.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

WorkingDirectory=/tmp/vuln-worker

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable vuln-worker
systemctl start vuln-worker

echo "[vuln-bootstrap] Worker service started."
sleep 2
systemctl status vuln-worker --no-pager || true
echo "[vuln-bootstrap] Bootstrap complete."
`, shellEscape(masterURL), shellEscape(workerSecret), shellEscape(name), maxTasks)
}

func (c *TencentCloudClient) DescribeInstance(ctx context.Context, instanceID string) (*tcvm.Instance, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	request := tcvm.NewDescribeInstancesRequest()
	request.InstanceIds = common.StringPtrs([]string{instanceID})

	response, err := c.client.DescribeInstances(request)
	if err != nil {
		return nil, err
	}

	if len(response.Response.InstanceSet) == 0 {
		return nil, fmt.Errorf("instance not found")
	}

	return response.Response.InstanceSet[0], nil
}

func (a *AutoScaler) Start(ctx context.Context) {
	if a.running {
		return
	}
	a.running = true

	go a.scaleLoop(ctx)
	log.Println("AutoScaler started")
}

func (a *AutoScaler) Stop() {
	if !a.running {
		return
	}

	close(a.stopChan)
	a.running = false
	log.Println("AutoScaler stopped")
}

func (a *AutoScaler) scaleLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopChan:
			return
		case <-ticker.C:
			a.checkAndScale(ctx)
		}
	}
}

func (a *AutoScaler) checkAndScale(ctx context.Context) {
	pendingCount, err := a.taskRepo.GetPendingCount(ctx)
	if err != nil {
		log.Printf("AutoScaler: failed to get pending tasks: %v", err)
		return
	}

	stats, err := a.workerRepo.GetStats(ctx)
	if err != nil {
		log.Printf("AutoScaler: failed to get worker stats: %v", err)
		return
	}

	activeNodes := stats.Online + stats.Busy + stats.Provisioning

	if pendingCount > 0 {
		neededNodes := int(pendingCount) / a.cfg.TasksPerWorker
		if neededNodes*a.cfg.TasksPerWorker < int(pendingCount) {
			neededNodes++
		}

		if neededNodes > a.cfg.MaxWorkers {
			neededNodes = a.cfg.MaxWorkers
		}

		if neededNodes > int(activeNodes) {
			nodesToCreate := neededNodes - int(activeNodes)
			log.Printf("AutoScaler: creating %d worker nodes (pending: %d, active: %d)",
				nodesToCreate, pendingCount, activeNodes)

			for i := 0; i < nodesToCreate; i++ {
				go a.createWorker(ctx)
			}
		}
	} else if int(activeNodes) > a.cfg.MinWorkers {
		idleNodes, err := a.workerRepo.GetIdleNodes(ctx, a.cfg.IdleTimeout)
		if err != nil {
			return
		}

		for _, node := range idleNodes {
			if int(activeNodes) <= a.cfg.MinWorkers {
				break
			}

			log.Printf("AutoScaler: terminating idle worker %s", node.Name)
			if err := a.terminateWorker(ctx, node); err != nil {
				log.Printf("AutoScaler: failed to terminate worker %s: %v", node.Name, err)
			}
			activeNodes--
		}
	}
}

func (a *AutoScaler) createWorker(ctx context.Context) {
	name := fmt.Sprintf("auto-worker-%s", uuid.New().String()[:8])

	instance, err := a.cloud.CreateWorkerInstance(ctx, name, a.serverURL, a.workerSecret, a.cfg.TasksPerWorker)
	if err != nil {
		log.Printf("AutoScaler: failed to create worker %s: %v", name, err)
		return
	}

	node := domain.NewWorkerNode(name, []string{"afrog", "httpx", "subfinder"}, a.cfg.TasksPerWorker)
	node.Status = domain.WorkerStatusProvisioning
	node.InstanceID = *instance.InstanceId
	node.IsSpot = true

	if err := a.workerRepo.Create(ctx, node); err != nil {
		log.Printf("AutoScaler: failed to register worker %s: %v", name, err)
	}

	log.Printf("AutoScaler: worker %s created (instance: %s)", name, *instance.InstanceId)
}

func (a *AutoScaler) terminateWorker(ctx context.Context, node *domain.WorkerNode) error {
	if node.InstanceID == "" {
		return fmt.Errorf("node has no instance ID")
	}

	if err := a.workerRepo.MarkTerminated(ctx, node.ID); err != nil {
		return err
	}

	if err := a.cloud.TerminateInstance(ctx, node.InstanceID); err != nil {
		return err
	}

	log.Printf("AutoScaler: worker %s terminated", node.Name)
	return nil
}

func (a *AutoScaler) ScaleUp(count int) error {
	ctx := context.Background()
	for i := 0; i < count; i++ {
		go a.createWorker(ctx)
	}
	return nil
}

func (a *AutoScaler) ScaleDown(count int) error {
	ctx := context.Background()
	idleNodes, err := a.workerRepo.GetIdleNodes(ctx, 0)
	if err != nil {
		return err
	}

	for i := 0; i < count && i < len(idleNodes); i++ {
		if err := a.terminateWorker(ctx, idleNodes[i]); err != nil {
			log.Printf("AutoScaler: failed to terminate worker: %v", err)
		}
	}

	return nil
}

// ListInstanceTypes returns available instance types for a zone
func (c *TencentCloudClient) ListInstanceTypes(ctx context.Context, region, zone string) ([]InstanceTypeConfig, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	targetRegion := region
	if targetRegion == "" {
		targetRegion = c.cfg.Region
	}

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"
	client, err := tcvm.NewClient(credential, targetRegion, cpf)
	if err != nil {
		return nil, fmt.Errorf("create cvm client for region %s: %w", targetRegion, err)
	}

	req := tcvm.NewDescribeZoneInstanceConfigInfosRequest()
	if zone != "" {
		req.Filters = []*tcvm.Filter{
			{Name: common.StringPtr("zone"), Values: []*string{common.StringPtr(zone)}},
		}
	}

	resp, err := client.DescribeZoneInstanceConfigInfos(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeZoneInstanceConfigInfos: %w", err)
	}

	seen := map[string]bool{}
	result := make([]InstanceTypeConfig, 0)
	if resp.Response != nil && resp.Response.InstanceTypeQuotaSet != nil {
		for _, item := range resp.Response.InstanceTypeQuotaSet {
			typeStr := *item.InstanceType
			if seen[typeStr] {
				continue
			}
			seen[typeStr] = true
			status := ""
			if item.Status != nil {
				status = *item.Status
			}
			it := InstanceTypeConfig{
				Type:   typeStr,
				Status: status,
			}
			if item.Cpu != nil {
				it.CPU = *item.Cpu
			}
			if item.Memory != nil {
				it.Memory = *item.Memory
			}
			if item.Gpu != nil {
				it.GPU = *item.Gpu
			}
			if item.TypeName != nil {
				it.TypeName = *item.TypeName
			}
			result = append(result, it)
		}
	}
	return result, nil
}

// ListImages returns available images in a region
func (c *TencentCloudClient) ListImages(ctx context.Context, region string) ([]ImageInfo, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	targetRegion := region
	if targetRegion == "" {
		targetRegion = c.cfg.Region
	}

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "cvm.tencentcloudapi.com"
	client, err := tcvm.NewClient(credential, targetRegion, cpf)
	if err != nil {
		return nil, fmt.Errorf("create cvm client for region %s: %w", targetRegion, err)
	}

	req := tcvm.NewDescribeImagesRequest()
	req.Filters = []*tcvm.Filter{
		{Name: common.StringPtr("image-type"), Values: []*string{common.StringPtr("PRIVATE_IMAGE")}},
	}
	req.Limit = common.Uint64Ptr(100)

	resp, err := client.DescribeImages(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeImages: %w", err)
	}

	result := make([]ImageInfo, 0)
	if resp.Response != nil && resp.Response.ImageSet != nil {
		for _, img := range resp.Response.ImageSet {
			info := ImageInfo{
				ImageID: *img.ImageId,
			}
			if img.ImageName != nil {
				info.ImageName = *img.ImageName
			}
			if img.OsName != nil {
				info.OSName = *img.OsName
			}
			if img.ImageState != nil {
				info.State = *img.ImageState
			}
			result = append(result, info)
		}
	}
	return result, nil
}

// ListVPCs returns VPCs in a region
func (c *TencentCloudClient) ListVPCs(ctx context.Context, region string) ([]VPCInfo, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	targetRegion := region
	if targetRegion == "" {
		targetRegion = c.cfg.Region
	}

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "vpc.tencentcloudapi.com"
	client, err := tvpc.NewClient(credential, targetRegion, cpf)
	if err != nil {
		return nil, fmt.Errorf("create vpc client for region %s: %w", targetRegion, err)
	}

	req := tvpc.NewDescribeVpcsRequest()
	req.Limit = common.StringPtr("100")

	resp, err := client.DescribeVpcs(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeVpcs: %w", err)
	}

	result := make([]VPCInfo, 0)
	if resp.Response != nil && resp.Response.VpcSet != nil {
		for _, v := range resp.Response.VpcSet {
			info := VPCInfo{VpcID: *v.VpcId}
			if v.VpcName != nil {
				info.VpcName = *v.VpcName
			}
			if v.CidrBlock != nil {
				info.CIDR = *v.CidrBlock
			}
			if v.IsDefault != nil {
				info.Default = *v.IsDefault
			}
			result = append(result, info)
		}
	}
	return result, nil
}

// ListSubnets returns subnets in a VPC
func (c *TencentCloudClient) ListSubnets(ctx context.Context, region, vpcID string) ([]SubnetInfo, error) {
	c.mu.RLock()
	credential := common.NewCredential(c.cfg.SecretID, c.cfg.SecretKey)
	c.mu.RUnlock()

	targetRegion := region
	if targetRegion == "" {
		targetRegion = c.cfg.Region
	}

	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = "vpc.tencentcloudapi.com"
	client, err := tvpc.NewClient(credential, targetRegion, cpf)
	if err != nil {
		return nil, fmt.Errorf("create vpc client for region %s: %w", targetRegion, err)
	}

	req := tvpc.NewDescribeSubnetsRequest()
	if vpcID != "" {
		req.Filters = []*tvpc.Filter{
			{Name: common.StringPtr("vpc-id"), Values: common.StringPtrs([]string{vpcID})},
		}
	}
	req.Limit = common.StringPtr("100")

	resp, err := client.DescribeSubnets(req)
	if err != nil {
		return nil, fmt.Errorf("DescribeSubnets: %w", err)
	}

	result := make([]SubnetInfo, 0)
	if resp.Response != nil && resp.Response.SubnetSet != nil {
		for _, s := range resp.Response.SubnetSet {
			info := SubnetInfo{SubnetID: *s.SubnetId}
			if s.SubnetName != nil {
				info.SubnetName = *s.SubnetName
			}
			if s.CidrBlock != nil {
				info.CIDR = *s.CidrBlock
			}
			if s.Zone != nil {
				info.Zone = *s.Zone
			}
			if s.IsDefault != nil {
				info.IsDefault = *s.IsDefault
			}
			result = append(result, info)
		}
	}
	return result, nil
}
