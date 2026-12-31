//go:build !linux

package kernel

import "errors"

func readTunHost() (tunHost, error) {
	return tunHost{}, errors.New("Tsubasa TUN 网关只支持 Linux 节点")
}
