//go:build linux && arm64 && !musl

package chatxdk

/*
#cgo LDFLAGS: -L${SRCDIR}/libs/linux_arm64 -lchat_xdk_ffi -lm -ldl -lpthread
*/
import "C"
