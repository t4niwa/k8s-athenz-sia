// Copyright 2026 The Athenz Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func awsTestConfig() *IdentityConfig {
	cfg := DefaultIdentityConfig()
	cfg.AttestationType = "aws"
	cfg.Endpoint = "https://zts.example.com/zts/v1"
	cfg.AWSRegion = "us-west-2"
	cfg.athenzDomain = "example.payments"
	cfg.athenzService = "client"
	cfg.PodUID = "12345678-1234-1234-1234-123456789012"
	return cfg
}

func TestAWSConfigDerivedIdentity(t *testing.T) {
	cfg := awsTestConfig()
	if err := cfg.loadDerivedConfig(); err != nil {
		t.Fatal(err)
	}
	identity := cfg.ServiceCert.Provider()
	if !cfg.ServiceCert.AWS.Use || cfg.ServiceCert.CopperArgos.Use || cfg.ServiceCert.LocalCert.Use {
		t.Fatal("wrong certificate mode")
	}
	if identity.Provider != "example.payments.us-west-2" {
		t.Fatalf("provider = %s", identity.Provider)
	}
	if identity.Subject.CommonName != "example.payments.client" || !reflect.DeepEqual(identity.Subject.OrganizationalUnit, []string{"example.payments.us-west-2"}) {
		t.Fatal("unexpected certificate subject")
	}
	if !reflect.DeepEqual(identity.Sans, []string{"client.example-payments.athenz.cloud"}) {
		t.Fatalf("DNS SANs = %v", identity.Sans)
	}
	if identity.Cert.Raw != "/var/lib/sia/certs/example.payments.client.cert.pem" || identity.Key.Raw != "/var/lib/sia/keys/example.payments.client.key.pem" {
		t.Fatal("unexpected output paths")
	}
	if cfg.Refresh != 15*time.Minute {
		t.Fatalf("refresh interval = %s", cfg.Refresh)
	}
	if cfg.SaTokenFile != "" {
		t.Fatal("AWS mode should not require a Kubernetes token file")
	}
}

func TestAWSConfigOverrides(t *testing.T) {
	cfg := awsTestConfig()
	cfg.athenzService = ""
	cfg.ServiceAccount = "api"
	cfg.providerService = "sys.auth.aws"
	cfg.DNSSuffix = "identity.example.com"
	cfg.certFile, cfg.keyFile = "/output/identity.cert.pem", "/output/identity.key.pem"
	cfg.AWSRoleARN = "arn:aws:iam::123456789012:role/services/example.payments.api"
	cfg.Refresh, cfg.refreshConfigured = time.Hour, true
	if err := cfg.loadDerivedConfig(); err != nil {
		t.Fatal(err)
	}
	identity := cfg.ServiceCert.Provider()
	if identity.AthenzServiceName != "api" || identity.Provider != "sys.auth.aws" || cfg.Refresh != time.Hour {
		t.Fatal("explicit configuration was not preserved")
	}
	if !reflect.DeepEqual(identity.Sans, []string{"api.example-payments.identity.example.com"}) {
		t.Fatalf("DNS SANs = %v", identity.Sans)
	}
	if identity.Cert.Raw != cfg.certFile || identity.Key.Raw != cfg.keyFile {
		t.Fatal("explicit output paths were not preserved")
	}
}

func TestAWSConfigRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*IdentityConfig)
		message string
	}{
		{"type", func(c *IdentityConfig) { c.AttestationType = "unknown" }, "ATTESTATION_TYPE"},
		{"region", func(c *IdentityConfig) { c.AWSRegion = "" }, "AWS_REGION"},
		{"domain", func(c *IdentityConfig) { c.athenzDomain = "" }, "ATHENZ_DOMAIN"},
		{"trailing domain separator", func(c *IdentityConfig) { c.athenzDomain = "example." }, "service names"},
		{"service", func(c *IdentityConfig) { c.athenzService = "../client" }, "service names"},
		{"qualified service", func(c *IdentityConfig) { c.athenzService = "example.client" }, "service names"},
		{"provider", func(c *IdentityConfig) { c.providerService = "example..us-west-2" }, "PROVIDER_SERVICE"},
		{"instance", func(c *IdentityConfig) { c.PodUID = "" }, "POD_UID"},
		{"http", func(c *IdentityConfig) { c.Endpoint = "http://zts.example.com" }, "HTTPS"},
		{"url user", func(c *IdentityConfig) { c.Endpoint = "https://user@zts.example.com" }, "HTTPS"},
		{"url query", func(c *IdentityConfig) { c.Endpoint += "?debug=true" }, "HTTPS"},
		{"suffix", func(c *IdentityConfig) { c.DNSSuffix = "https://example.com" }, "DNS_SUFFIX"},
		{"role name", func(c *IdentityConfig) { c.AWSRoleARN = "arn:aws:iam::123456789012:role/different.service" }, "AWS_SERVICE_ROLE_ARN"},
		{"role account", func(c *IdentityConfig) { c.AWSRoleARN = "arn:aws:iam::invalidvalue:role/example.payments.client" }, "AWS_SERVICE_ROLE_ARN"},
		{"role type", func(c *IdentityConfig) {
			c.AWSRoleARN = "arn:aws:sts::123456789012:assumed-role/example.payments.client/session"
		}, "AWS_SERVICE_ROLE_ARN"},
		{"interval", func(c *IdentityConfig) { c.Refresh = 0; c.refreshConfigured = true }, "REFRESH_INTERVAL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := awsTestConfig()
			tc.change(cfg)
			err := cfg.loadDerivedConfig()
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %s error, got %v", tc.message, err)
			}
		})
	}
}

func TestAWSConfigEnvironmentAndFlags(t *testing.T) {
	for key, value := range map[string]string{
		"ATTESTATION_TYPE": "aws", "AWS_DEFAULT_REGION": "us-east-1", "AWS_REGION": "us-west-2",
		"ATHENZ_DOMAIN": "example", "ATHENZ_SERVICE": "client", "REFRESH_INTERVAL": "10m",
		"AWS_SERVICE_ROLE_ARN": "arn:aws:iam::123456789012:role/example.client",
	} {
		t.Setenv(key, value)
	}
	cfg := DefaultIdentityConfig()
	if err := cfg.loadFromENV(); err != nil {
		t.Fatal(err)
	}
	if cfg.AWSRegion != "us-west-2" || cfg.AttestationType != "aws" || !cfg.refreshConfigured {
		t.Fatal("environment options were not loaded")
	}
	if err := cfg.loadFromFlag("sia", []string{"--aws-region=eu-west-1", "--athenz-service=api", "--aws-service-role-arn=", "--refresh-interval=24h"}); err != nil {
		t.Fatal(err)
	}
	if cfg.AWSRegion != "eu-west-1" || cfg.athenzService != "api" || cfg.AWSRoleARN != "" || cfg.Refresh != 24*time.Hour {
		t.Fatal("flags did not override environment")
	}
}

func TestAWSConfigDoesNotChangeKubernetesDefaults(t *testing.T) {
	cfg := DefaultIdentityConfig()
	if err := cfg.derivedAWSConfig(); err != nil {
		t.Fatal(err)
	}
	if cfg.providerService != "" || cfg.keyFile != "" || cfg.certFile != "" || cfg.Refresh != 24*time.Hour {
		t.Fatal("Kubernetes defaults changed")
	}
}

func TestAWSWebIdentityConfig(t *testing.T) {
	cfg := awsTestConfig()
	t.Setenv("ATTESTATION_TYPE", "aws-web-identity")
	t.Setenv("AWS_WEB_IDENTITY_AUDIENCE", "https://zts.example.com")
	if err := cfg.loadFromENV(); err != nil {
		t.Fatal(err)
	}
	if cfg.AttestationType != AWSWebIdentity || cfg.AWSWebIdentityAudience != "https://zts.example.com" {
		t.Fatal("web identity environment ignored")
	}
	if err := cfg.loadFromFlag("sia", []string{"--aws-web-identity-audience=example-zts"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.loadDerivedConfig(); err != nil {
		t.Fatal(err)
	}
	if cfg.AWSWebIdentityAudience != "example-zts" || !cfg.ServiceCert.AWS.Use || cfg.ServiceCert.CopperArgos.Use {
		t.Fatal("expected AWS mode with the overridden audience")
	}
	for _, test := range []struct{ mode, audience string }{
		{AWSWebIdentity, ""}, {AWSWebIdentity, " "}, {"aws", "zts"}, {"kubernetes", "zts"},
	} {
		cfg := awsTestConfig()
		cfg.AttestationType, cfg.AWSWebIdentityAudience = test.mode, test.audience
		if err := cfg.derivedAWSConfig(); err == nil {
			t.Errorf("accepted mode %q with audience %q", test.mode, test.audience)
		}
	}
}
