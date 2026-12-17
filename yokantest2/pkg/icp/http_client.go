package icp

import (
	"fmt"
	"net/http"
	"time"

	"yokantest2/internal/utils"
)

func newManagedICPHTTPClient(timeout time.Duration, base *http.Transport) (*http.Client, error) {
	if base != nil {
		transport, err := utils.CreateManagedHTTPTransport(base, utils.ManagedTransportOptions{
			TrafficClass: utils.ProxyClassICP,
		})
		if err != nil {
			return nil, err
		}
		return &http.Client{
			Timeout:   timeout,
			Transport: transport,
		}, nil
	}

	return utils.CreateManagedHTTPClient(timeout, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassICP,
	})
}

func newFailingICPHTTPClient(timeout time.Duration, err error) *http.Client {
	if err != nil {
		err = fmt.Errorf("ICP代理配置无效: %w", err)
	}
	return utils.NewFailingHTTPClient(timeout, err)
}
