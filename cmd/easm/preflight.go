package main

import "log/slog"

// Run before opening storage or starting any service, including maintenance
// commands. Both checks are advisory: native engines do not depend on libpcap.
func checkStartup(euid int, logger *slog.Logger, pcap func() (string, error)) {
	if euid != 0 {
		logger.Warn("当前不是 root 用户，程序将继续运行；SYN 等原始套接字探测可能需要 root 或 CAP_NET_RAW 权限", "euid", euid)
	}
	version, err := pcap()
	if err != nil {
		logger.Warn("未检测到 libpcap 运行库；当前原生扫描引擎不依赖 libpcap，程序继续启动", "detail", err)
		return
	}
	logger.Info("已检测到 libpcap（当前原生扫描引擎不依赖此库）", "libpcap", version)
}
