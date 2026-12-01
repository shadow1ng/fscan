package common

/*
logger.go - 日志系统简化接口

提供统一的日志API，底层使用logging包实现。
*/

import (
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common/logging"
)

var (
	globalLogger     *logging.Logger
	loggerMu         sync.RWMutex
	silentLoggerRefs int
)

func ensureGlobalLogger() *logging.Logger {
	loggerMu.RLock()
	l := globalLogger
	loggerMu.RUnlock()
	if l != nil {
		return l
	}

	loggerMu.Lock()
	defer loggerMu.Unlock()
	if globalLogger == nil {
		fv := GetFlagVars()
		level := getLogLevelFromString(fv.LogLevel)
		config := &logging.LoggerConfig{
			Level:        level,
			EnableColor:  !fv.NoColor,
			SlowOutput:   false,
			ShowProgress: !fv.DisableProgress,
			Silent:       fv.Silent || silentLoggerRefs > 0,
			StartTime:    GetGlobalState().GetStartTime(),
		}
		if fv.Debug {
			config.DebugLogFile = "fscan_debug.log"
		}
		globalLogger = logging.NewLogger(config)
		globalLogger.SetCoordinatedOutput(LogWithProgress)
	}
	return globalLogger
}

func withGlobalLogger(fn func(*logging.Logger)) {
	ensureGlobalLogger()
	loggerMu.RLock()
	defer loggerMu.RUnlock()
	if globalLogger != nil {
		fn(globalLogger)
	}
}

func getLogLevelFromString(levelStr string) logging.LogLevel {
	switch strings.ToLower(levelStr) {
	case "all":
		return logging.LevelAll
	case "error":
		return logging.LevelError
	case "base":
		return logging.LevelBase
	case "info":
		return logging.LevelInfo
	case "success":
		return logging.LevelSuccess
	case "debug":
		return logging.LevelDebug
	case "info,success":
		return logging.LevelInfoSuccess
	case "base,info,success", "base_info_success":
		return logging.LevelBaseInfoSuccess
	default:
		return logging.LevelInfoSuccess
	}
}

// InitLogger 初始化日志系统
func InitLogger() {
	withGlobalLogger(func(l *logging.Logger) { l.Initialize() })
}

// LogDebug 输出调试日志
func LogDebug(msg string) { withGlobalLogger(func(l *logging.Logger) { l.Debug(msg) }) }

// LogInfo 输出信息日志
func LogInfo(msg string) { withGlobalLogger(func(l *logging.Logger) { l.Info(msg) }) }

// LogSuccess 输出成功日志（Web指纹等）
func LogSuccess(result string) { withGlobalLogger(func(l *logging.Logger) { l.Success(result) }) }

// LogVuln 输出漏洞/重要发现日志（密码成功、漏洞等）
func LogVuln(result string) { withGlobalLogger(func(l *logging.Logger) { l.Vuln(result) }) }

// LogError 输出错误日志
func LogError(errMsg string) { withGlobalLogger(func(l *logging.Logger) { l.Error(errMsg) }) }

// CloseLogger 关闭日志系统，释放文件资源
func CloseLogger() {
	loggerMu.Lock()
	defer loggerMu.Unlock()
	closeLoggerLocked()
}

// PushSilentLogger suppresses process-wide legacy log output until the returned
// restore function is called. It is reference counted so concurrent embedded
// scans can overlap safely.
func PushSilentLogger() func() {
	loggerMu.Lock()
	silentLoggerRefs++
	resetLoggerLocked()
	loggerMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			loggerMu.Lock()
			if silentLoggerRefs > 0 {
				silentLoggerRefs--
			}
			resetLoggerLocked()
			loggerMu.Unlock()
		})
	}
}

func resetLoggerLocked() {
	closeLoggerLocked()
	globalLogger = nil
}

func closeLoggerLocked() {
	if globalLogger != nil {
		globalLogger.Close()
		globalLogger = nil
	}
}
