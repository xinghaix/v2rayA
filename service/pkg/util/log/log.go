// Modified from https://github.com/fatedier/frp/blob/master/pkg/util/log/log.go
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package log

import (
	"os"
	"sync/atomic"

	jsoniter "github.com/json-iterator/go"

	"github.com/v2rayA/beego/v2/logs"
)

// Log is the under log object
var Log *logs.BeeLogger

var activeLogLevel atomic.Int32

func init() {
	Log = logs.NewLogger(200)
	Log.EnableFuncCallDepth(true)
	// Stack from runtime.Caller inside beego's writeMsg:
	//   0: (*BeeLogger).writeMsg -> 1: (*BeeLogger).<Level> -> 2: log.<Level> (noinline) -> 3: caller.
	// beego v2's NewLogger already defaults to 3; adding +1 shifted every log line
	// up to the caller's caller (e.g., once.go:78 or asm_amd64.s).
	Log.SetLogFuncCallDepth(3)
	activeLogLevel.Store(logs.LevelDebug)
}

func InitLog(logWay string, logFile string, logLevel string, maxdays int64, disableLogColor bool, disableTimestamp bool) {
	SetLogFile(logWay, logFile, maxdays, disableLogColor, disableTimestamp)
	SetLogLevel(logLevel)
}

// SetLogFile to configure log params
// logWay: file or console
func SetLogFile(logWay string, logFile string, maxdays int64, disableLogColor bool, disableTimestamp bool) {
	if logWay == "console" {
		params := ""
		b, _ := jsoniter.Marshal(map[string]interface{}{
			"color":     !disableLogColor,
			"timestamp": !disableTimestamp,
		})
		params = string(b)
		Log.SetLogger("console", params)
		// Keep the recent tail in memory so the web log viewer works when no
		// log file is configured.
		Log.SetLogger("memory", "")
	} else {
		b, _ := jsoniter.Marshal(map[string]interface{}{
			"filename": logFile,
			"maxdays":  maxdays,
		})
		params := string(b)
		Log.SetLogger("file", params)
		// GetLogger reads the file directly when --log-file is set; detach the
		// memory buffer so we do not hold a duplicate multi-MiB log copy in RAM.
		_ = Log.DelLogger("memory")
		ResetMemory()
	}
}
func ParseLevel(logLevel string) int {
	level := 4 // warning
	switch logLevel {
	case "error":
		level = 3
	case "warn":
		level = 4
	case "warning":
		level = 4
	case "info":
		level = 6
	case "debug":
		level = 7
	case "trace":
		level = 8
	default:
		level = 4
	}
	return level
}

// SetLogLevel set log level, default is warning
// value: error, warning, info, debug, trace
func SetLogLevel(logLevel string) {
	level := ParseLevel(logLevel)
	Log.SetLevel(level)
	activeLogLevel.Store(int32(level))
}

// InfoEnabled reports whether Info-level log lines will currently be emitted.
func InfoEnabled() bool {
	return activeLogLevel.Load() >= logs.LevelInformational
}

// wrap log

//go:noinline
func Alert(format string, v ...interface{}) {
	Log.Alert(format, v...)
}

//go:noinline
func Error(format string, v ...interface{}) {
	Log.Error(format, v...)
}

//go:noinline
func Fatal(format string, v ...interface{}) {
	Log.Error(format, v...)
	os.Exit(1)
}

//go:noinline
func Warn(format string, v ...interface{}) {
	Log.Warn(format, v...)
}

//go:noinline
func Info(format string, v ...interface{}) {
	Log.Info(format, v...)
}

//go:noinline
func Debug(format string, v ...interface{}) {
	Log.Debug(format, v...)
}

//go:noinline
func Trace(format string, v ...interface{}) {
	Log.Trace(format, v...)
}
