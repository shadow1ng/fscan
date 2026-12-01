//go:build !web

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/debug"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/core"

	// 导入统一插件系统
	_ "github.com/shadow1ng/fscan/plugins/local"
	_ "github.com/shadow1ng/fscan/plugins/services"
	_ "github.com/shadow1ng/fscan/plugins/web"
)

func main() {
	os.Exit(run())
}

func run() int {
	// 启动 pprof（仅调试版本）
	debug.Start()
	defer debug.Stop()

	// 解析命令行参数
	var info common.HostInfo
	if err := common.Flag(&info); err != nil {
		if err == common.ErrShowHelp {
			return 0 // 显示帮助是正常退出
		}
		common.LogError(i18n.Tr("param_error", err))
		return 1
	}

	flags := common.GetFlagVars()
	if flags.ListPlugins {
		if err := printPluginList(os.Stdout); err != nil {
			common.LogError(i18n.Tr("error_generic", err))
			return 1
		}
		return 0
	}

	// 检查参数互斥性
	if err := common.ValidateExclusiveParams(&info); err != nil {
		common.LogError(i18n.Tr("error_generic", err))
		return 1
	}
	setPluginDefaultPorts(flags)

	// 统一初始化：解析 → 配置 → 输出
	result, err := common.Initialize(&info)
	if err != nil {
		common.LogError(i18n.Tr("init_failed", err))
		return 1
	}

	// 设置信号处理：首次 Ctrl+C 通过 context 优雅取消并落盘；再次 Ctrl+C 立即强退
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		common.LogInfo(i18n.GetText("received_exit_signal"))
		// 监听二次中断信号以防底层阻塞无法退出
		forceSig := make(chan os.Signal, 1)
		signal.Notify(forceSig, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(forceSig)
		<-forceSig
		_ = common.Cleanup()
		os.Exit(130)
	}()
	defer func() { _ = common.Cleanup() }()
	defer common.CloseLogger()

	// 执行扫描
	if _, err := core.RunScan(ctx, *result.Info, result.Session); err != nil {
		if ctx.Err() != nil {
			return 130
		}
		common.LogError(i18n.Tr("error_generic", err))
		return 1
	}

	return 0
}
