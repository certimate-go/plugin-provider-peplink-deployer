package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type accessConfig struct {
	ServerURL string `json:"serverUrl"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Insecure  bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	CertificateType string `json:"certificateType"`
}

var success = regexp.MustCompile(`\bSuccess\b`)

func deploy(ctx context.Context, access accessConfig, config deployConfig, cert, key string, _ *slog.Logger) error {
	if access.Username == "" || access.Password == "" {
		return fmt.Errorf("username and password are required")
	}
	kind := config.CertificateType
	switch kind {
	case "":
		kind = "webadmin"
	case "webadmin", "chub", "openvpn", "portal", "webproxy", "wwan_ca", "wwan_client":
	default:
		return fmt.Errorf("unsupported certificate type")
	}
	client, err := newAPIClient(access.ServerURL, true, access.Insecure)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()

	form := url.Values{"func": {"login"}, "username": {access.Username}, "password": {access.Password}}
	headers := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	response, err := client.request(ctx, http.MethodPost, "/cgi-bin/MANGA/api.cgi", strings.NewReader(form.Encode()), headers)
	if err != nil {
		return fmt.Errorf("log in to Peplink: %w", err)
	}
	if err := response.checkStatus("log in to Peplink"); err != nil {
		return err
	}
	session := response.cookie("bauth")
	if session == nil {
		return fmt.Errorf("Peplink did not return a login cookie")
	}
	headers.Set("Cookie", (&http.Cookie{Name: session.Name, Value: session.Value}).String())
	headers.Set("Origin", client.base.Scheme+"://"+client.base.Host)
	headers.Set("X-Requested-With", "XMLHttpRequest")
	form = url.Values{
		"cert_type": {kind}, "cert_uid": {""}, "section": {"CERT_modify"},
		"key_pem": {key}, "key_pem_passphrase": {""}, "key_pem_passphrase_confirm": {""}, "cert_pem": {cert},
	}
	response, err = client.request(ctx, http.MethodPost, "/cgi-bin/MANGA/admin.cgi", strings.NewReader(form.Encode()), headers)
	if err != nil {
		return fmt.Errorf("upload Peplink certificate: %w", err)
	}
	if err := response.checkStatus("upload Peplink certificate"); err != nil {
		return err
	}
	if !success.Match(response.body) {
		return fmt.Errorf("Peplink did not confirm the certificate update")
	}
	return nil
}
