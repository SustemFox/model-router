package main

import (
	"os/exec"
	"runtime"
	"time"
)

// openBrowser открывает панель в браузере по умолчанию.
// Ошибка не критична: адрес панели напечатан в консоли.
func openBrowser(url string) {
	time.Sleep(400 * time.Millisecond)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
