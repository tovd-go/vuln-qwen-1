package config

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/viper"
)

type Config struct {
	Server   ServerConfig   `mapstructure:"server"`
	Database DatabaseConfig `mapstructure:"database"`
	Redis    RedisConfig    `mapstructure:"redis"`
	Cloud    CloudConfig    `mapstructure:"cloud"`
	Worker   WorkerConfig   `mapstructure:"worker"`
	JWT      JWTConfig      `mapstructure:"jwt"`
	Log      LogConfig      `mapstructure:"log"`
}

type ServerConfig struct {
	Host            string        `mapstructure:"host"`
	Port            int           `mapstructure:"port"`
	Mode            string        `mapstructure:"mode"`
	ReadTimeout     time.Duration `mapstructure:"read_timeout"`
	WriteTimeout    time.Duration `mapstructure:"write_timeout"`
	ShutdownTimeout time.Duration `mapstructure:"shutdown_timeout"`
}

type DatabaseConfig struct {
	Host            string        `mapstructure:"host"`
	Port            int           `mapstructure:"port"`
	User            string        `mapstructure:"user"`
	Password        string        `mapstructure:"password"`
	DBName          string        `mapstructure:"db_name"`
	SSLMode         string        `mapstructure:"ssl_mode"`
	MaxOpenConns    int           `mapstructure:"max_open_conns"`
	MaxIdleConns    int           `mapstructure:"max_idle_conns"`
	ConnMaxLifetime time.Duration `mapstructure:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `mapstructure:"conn_max_idle_time"`
}

type RedisConfig struct {
	Host        string `mapstructure:"host"`
	Port        int    `mapstructure:"port"`
	Password    string `mapstructure:"password"`
	DB          int    `mapstructure:"db"`
	PoolSize    int    `mapstructure:"pool_size"`
	MinIdleConn int    `mapstructure:"min_idle_conn"`
}

type CloudConfig struct {
	Provider        string        `mapstructure:"provider"`
	TencentCloud    TencentConfig `mapstructure:"tencent"`
	AutoScale       AutoScaleConfig `mapstructure:"auto_scale"`
}

type TencentConfig struct {
	SecretID     string `mapstructure:"secret_id"`
	SecretKey    string `mapstructure:"secret_key"`
	Region       string `mapstructure:"region"`
	Zone         string `mapstructure:"zone"`
	VPCID        string `mapstructure:"vpc_id"`
	SubnetID     string `mapstructure:"subnet_id"`
	ImageID      string `mapstructure:"image_id"`
	InstanceType string `mapstructure:"instance_type"`
}

type AutoScaleConfig struct {
	Enabled          bool          `mapstructure:"enabled"`
	MinWorkers       int           `mapstructure:"min_workers"`
	MaxWorkers       int           `mapstructure:"max_workers"`
	CheckInterval    time.Duration `mapstructure:"check_interval"`
	IdleTimeout      time.Duration `mapstructure:"idle_timeout"`
	TasksPerWorker   int           `mapstructure:"tasks_per_worker"`
}

type WorkerConfig struct {
	Name           string        `mapstructure:"name"`
	Secret         string        `mapstructure:"secret"`
	ServerURL      string        `mapstructure:"server_url"`
	MaxConcurrent  int           `mapstructure:"max_concurrent"`
	HeartbeatInterval time.Duration `mapstructure:"heartbeat_interval"`
	TaskPollInterval time.Duration `mapstructure:"task_poll_interval"`
	ToolsDir       string        `mapstructure:"tools_dir"`
	WorkDir        string        `mapstructure:"work_dir"`
	ServerURLFile string        `mapstructure:"server_url_file"`
}

type JWTConfig struct {
	Secret     string        `mapstructure:"secret"`
	Expiration time.Duration `mapstructure:"expiration"`
	Issuer     string        `mapstructure:"issuer"`
}

type LogConfig struct {
	Level      string `mapstructure:"level"`
	Format     string `mapstructure:"format"`
	Output     string `mapstructure:"output"`
	MaxSize    int    `mapstructure:"max_size"`
	MaxBackups int    `mapstructure:"max_backups"`
	MaxAge     int    `mapstructure:"max_age"`
}

func Load(configPath string) (*Config, error) {
	v := viper.New()

	v.SetConfigFile(configPath)
	v.SetConfigType("yaml")

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	v.SetEnvPrefix("VULN")
	v.AutomaticEnv()

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	setDefaults(&cfg)
	validateConfig(&cfg)

	return &cfg, nil
}

func setDefaults(cfg *Config) {
	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8080
	}
	if cfg.Server.Mode == "" {
		cfg.Server.Mode = "release"
	}
	if cfg.Server.ReadTimeout == 0 {
		cfg.Server.ReadTimeout = 15 * time.Second
	}
	if cfg.Server.WriteTimeout == 0 {
		cfg.Server.WriteTimeout = 15 * time.Second
	}
	if cfg.Server.ShutdownTimeout == 0 {
		cfg.Server.ShutdownTimeout = 10 * time.Second
	}

	if cfg.Database.Host == "" {
		cfg.Database.Host = "localhost"
	}
	if cfg.Database.Port == 0 {
		cfg.Database.Port = 5432
	}
	if cfg.Database.SSLMode == "" {
		cfg.Database.SSLMode = "disable"
	}
	if cfg.Database.MaxOpenConns == 0 {
		cfg.Database.MaxOpenConns = 100
	}
	if cfg.Database.MaxIdleConns == 0 {
		cfg.Database.MaxIdleConns = 10
	}
	if cfg.Database.ConnMaxLifetime == 0 {
		cfg.Database.ConnMaxLifetime = time.Hour
	}
	if cfg.Database.ConnMaxIdleTime == 0 {
		cfg.Database.ConnMaxIdleTime = 10 * time.Minute
	}

	if cfg.Redis.Host == "" {
		cfg.Redis.Host = "localhost"
	}
	if cfg.Redis.Port == 0 {
		cfg.Redis.Port = 6379
	}
	if cfg.Redis.PoolSize == 0 {
		cfg.Redis.PoolSize = 50
	}
	if cfg.Redis.MinIdleConn == 0 {
		cfg.Redis.MinIdleConn = 10
	}

	if cfg.Cloud.Provider == "" {
		cfg.Cloud.Provider = "tencent"
	}
	if cfg.Cloud.TencentCloud.Region == "" {
		cfg.Cloud.TencentCloud.Region = "ap-guangzhou"
	}
	if cfg.Cloud.AutoScale.CheckInterval == 0 {
		cfg.Cloud.AutoScale.CheckInterval = 30 * time.Second
	}
	if cfg.Cloud.AutoScale.IdleTimeout == 0 {
		cfg.Cloud.AutoScale.IdleTimeout = 10 * time.Minute
	}
	if cfg.Cloud.AutoScale.TasksPerWorker == 0 {
		cfg.Cloud.AutoScale.TasksPerWorker = 5
	}
	if cfg.Cloud.AutoScale.MinWorkers == 0 {
		cfg.Cloud.AutoScale.MinWorkers = 2
	}
	if cfg.Cloud.AutoScale.MaxWorkers == 0 {
		cfg.Cloud.AutoScale.MaxWorkers = 20
	}

	if cfg.Worker.HeartbeatInterval == 0 {
		cfg.Worker.HeartbeatInterval = 30 * time.Second
	}
	if cfg.Worker.TaskPollInterval == 0 {
		cfg.Worker.TaskPollInterval = 10 * time.Second
	}
	if cfg.Worker.MaxConcurrent == 0 {
		cfg.Worker.MaxConcurrent = 5
	}
	if cfg.Worker.ToolsDir == "" {
		cfg.Worker.ToolsDir = "/opt/tools"
	}
	if cfg.Worker.WorkDir == "" {
		cfg.Worker.WorkDir = "/tmp/vuln-worker"
	}

	if cfg.JWT.Expiration == 0 {
		cfg.JWT.Expiration = 24 * time.Hour
	}
	if cfg.JWT.Issuer == "" {
		cfg.JWT.Issuer = "vuln-platform"
	}

	if cfg.Log.Level == "" {
		cfg.Log.Level = "info"
	}
	if cfg.Log.Format == "" {
		cfg.Log.Format = "json"
	}
	if cfg.Log.MaxSize == 0 {
		cfg.Log.MaxSize = 100
	}
	if cfg.Log.MaxBackups == 0 {
		cfg.Log.MaxBackups = 10
	}
	if cfg.Log.MaxAge == 0 {
		cfg.Log.MaxAge = 30
	}
}

func validateConfig(cfg *Config) {
	if cfg.Database.User == "" {
		cfg.Database.User = "vuln"
	}
	if cfg.Database.DBName == "" {
		cfg.Database.DBName = "vuln_platform"
	}

	if cfg.JWT.Secret == "" {
		cfg.JWT.Secret = os.Getenv("JWT_SECRET")
		if cfg.JWT.Secret == "" {
			cfg.JWT.Secret = "your-secret-key-change-in-production"
		}
	}

	if cfg.Worker.Secret == "" {
		cfg.Worker.Secret = os.Getenv("WORKER_SECRET")
		if cfg.Worker.Secret == "" {
			cfg.Worker.Secret = "worker-secret-key-change-in-production"
		}
	}

	if cfg.Cloud.TencentCloud.SecretID == "" {
		cfg.Cloud.TencentCloud.SecretID = os.Getenv("TENCENT_SECRET_ID")
	}
	if cfg.Cloud.TencentCloud.SecretKey == "" {
		cfg.Cloud.TencentCloud.SecretKey = os.Getenv("TENCENT_SECRET_KEY")
	}
}

func (c *DatabaseConfig) DSN() string {
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		c.Host, c.Port, c.User, c.Password, c.DBName, c.SSLMode)
}

func (c *RedisConfig) Addr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}
