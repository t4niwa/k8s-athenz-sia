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

package certificate

import (
	"context"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AthenZ/athenz/clients/go/zts"
	"github.com/AthenZ/k8s-athenz-sia/v3/pkg/config"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type awsTestTransport func(*http.Request) (*http.Response, error)

func (f awsTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type dummyWebIdentity struct{}

func (dummyWebIdentity) GetIdentityToken() ([]byte, error) {
	return []byte("dummy-not-a-jwt"), nil
}

// These deliberately invalid strings are synthetic data, not AWS credentials.
func dummyAWSCredentials() aws.Credentials {
	return aws.Credentials{AccessKeyID: "dummy-access", SecretAccessKey: "dummy-secret", SessionToken: "dummy-session"}
}

func awsIdentityTestConfig() *config.IdentityConfig {
	return &config.IdentityConfig{
		Init: true, AWSRegion: "us-west-2", PodUID: "12345678-1234-1234-1234-123456789012",
		SaTokenFile: "/must-not-be-read/token",
		ServiceCert: config.DerivedServiceCert{AWS: config.InstanceProviderMode{
			Use: true, Provider: "example.us-west-2", AthenzDomainName: "example", AthenzServiceName: "client",
			Subject: &pkix.Name{CommonName: "example.client", OrganizationalUnit: []string{"example.us-west-2"}},
			Sans:    []string{"client.example.athenz.cloud"},
		}},
	}
}

func TestAWSAttestationContractAndRotation(t *testing.T) {
	calls := 0
	a := &awsAttestor{role: "example.client", credentials: aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		calls++
		c := dummyAWSCredentials()
		c.SessionToken = fmt.Sprintf("dummy-session-%d", calls)
		return c, nil
	})}
	for i := 1; i <= 2; i++ {
		data, err := a.data(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		if err := json.Unmarshal([]byte(data), &fields); err != nil {
			t.Fatal(err)
		}
		// Contract: Athenz libs/go/sia/aws/attestation and InstanceAWSProvider.
		expected := map[string]string{"role": "example.client", "access": "dummy-access", "secret": "dummy-secret", "token": fmt.Sprintf("dummy-session-%d", i)}
		if !reflect.DeepEqual(fields, expected) {
			t.Fatal("unexpected AWS attestation fields or stale credentials")
		}
	}
}

func TestAWSAttestationRejectsMissingExpiredAndFailedCredentials(t *testing.T) {
	for _, test := range []struct {
		name        string
		credentials aws.Credentials
		err         error
	}{
		{"missing", aws.Credentials{}, nil},
		{"long lived", aws.Credentials{AccessKeyID: "dummy-access", SecretAccessKey: "dummy-secret"}, nil},
		{"expired", aws.Credentials{AccessKeyID: "dummy-access", SecretAccessKey: "dummy-secret", SessionToken: "dummy-session", CanExpire: true, Expires: time.Now().Add(-time.Minute)}, nil},
		{"error", aws.Credentials{}, errors.New("dummy-private-error-content")},
		{"canceled", aws.Credentials{}, context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := &awsAttestor{credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return test.credentials, test.err })}
			data, err := a.data(context.Background())
			if err == nil || data != "" {
				t.Fatal("expected failure without attestation data")
			}
			if strings.Contains(err.Error(), "dummy-private") || strings.Contains(err.Error(), "dummy-secret") {
				t.Fatal("credential error leaked its contents")
			}
		})
	}
}

func assumeRoleResponse(calls int) string {
	return fmt.Sprintf(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>dummy-assumed-access</AccessKeyId><SecretAccessKey>dummy-assumed-secret</SecretAccessKey><SessionToken>dummy-assumed-session-%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, calls, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
}

func TestAWSAssumeServiceRole(t *testing.T) {
	idCfg := awsIdentityTestConfig()
	idCfg.AWSRoleARN = "arn:aws:iam::123456789012:role/services/example.client"
	calls := 0
	cfg := aws.Config{Region: "us-west-2", Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return dummyAWSCredentials(), nil }),
		HTTPClient: &http.Client{Transport: awsTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "sts.us-west-2.amazonaws.com" {
				t.Fatalf("STS endpoint = %s", r.URL.Host)
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("Action") != "AssumeRole" || r.Form.Get("RoleArn") != idCfg.AWSRoleARN || r.Form.Get("RoleSessionName") != idCfg.PodUID {
				t.Fatal("wrong service-role request")
			}
			response := assumeRoleResponse(calls)
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/xml"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
		})},
	}
	a := awsAttestorFromConfig(cfg, idCfg)
	for i := 0; i < 2; i++ {
		data, err := a.data(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		if err := json.Unmarshal([]byte(data), &fields); err != nil {
			t.Fatal(err)
		}
		if fields["access"] != "dummy-assumed-access" || fields["role"] != "example.client" {
			t.Fatal("did not use the service-role credentials")
		}
	}
	if calls != 1 {
		t.Fatalf("expected SDK credential cache, STS calls = %d", calls)
	}
	a.credentials.(*aws.CredentialsCache).Invalidate()
	data, err := a.data(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(data), &fields); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || fields["token"] != "dummy-assumed-session-2" {
		t.Fatal("did not retrieve fresh service-role credentials after cache invalidation")
	}
}

func TestAWSIRSAWithSDKProvider(t *testing.T) {
	idCfg := awsIdentityTestConfig()
	requests := 0
	cfg := aws.Config{Region: "us-west-2", HTTPClient: &http.Client{Transport: awsTestTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("RoleArn") != "arn:aws:iam::123456789012:role/example.client" || r.Form.Get("WebIdentityToken") != "dummy-not-a-jwt" {
			t.Fatal("unexpected IRSA request")
		}
		response := fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>dummy-irsa-access</AccessKeyId><SecretAccessKey>dummy-irsa-secret</SecretAccessKey><SessionToken>dummy-irsa-session</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/xml"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}}
	cfg.Credentials = aws.NewCredentialsCache(stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(cfg), "arn:aws:iam::123456789012:role/example.client", dummyWebIdentity{}, func(o *stscreds.WebIdentityRoleOptions) {
		o.RoleSessionName = idCfg.PodUID
	}))
	a := awsAttestorFromConfig(cfg, idCfg)
	data, err := a.data(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(data), &fields); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || fields["role"] != "example.client" || fields["access"] != "dummy-irsa-access" || fields["token"] != "dummy-irsa-session" {
		t.Fatal("IRSA temporary credentials were not passed to AWS attestation")
	}
}

func TestAWSInstanceRegisterAndRefresh(t *testing.T) {
	cfg := awsIdentityTestConfig()
	credentialCalls := 0
	a := &awsAttestor{role: "example.client", credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		credentialCalls++
		c := dummyAWSCredentials()
		c.SessionToken = fmt.Sprintf("dummy-session-%d", credentialCalls)
		return c, nil
	})}
	checkAWSRequests(t, cfg, a, func(data map[string]string, call int) {
		if data["token"] != fmt.Sprintf("dummy-session-%d", call) {
			t.Fatal("request used stale credentials")
		}
	})
}

func checkAWSRequests(t *testing.T, cfg *config.IdentityConfig, a *awsAttestor, check func(map[string]string, int)) {
	t.Helper()
	paths := []string{}
	client := zts.NewClient("https://zts.example.com/zts/v1", awsTestTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		if r.Method != "POST" {
			t.Fatal("expected POST")
		}
		var request map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		var raw string
		if err := json.Unmarshal(request["attestationData"], &raw); err != nil {
			t.Fatal(err)
		}
		var data map[string]string
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			t.Fatal(err)
		}
		check(data, len(paths))
		if len(paths) == 1 || len(paths) == 3 {
			for key, want := range map[string]string{"provider": "example.us-west-2", "domain": "example", "service": "client"} {
				var got string
				if err := json.Unmarshal(request[key], &got); err != nil || got != want {
					t.Fatalf("invalid %s", key)
				}
			}
		}
		status := http.StatusCreated
		if r.URL.Path != "/zts/v1/instance" {
			status = http.StatusOK
		}
		response := fmt.Sprintf(`{"provider":"example.us-west-2","name":"example.client","instanceId":%q,"x509Certificate":"dummy-non-certificate"}`, cfg.PodUID)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
	}))
	h := &identityHandler{idCfg: cfg, client: client, domain: "example", service: "client", awsAttestor: a}
	if _, err := h.requestInstanceIdentity(context.Background(), []byte("dummy-non-csr"), false); err != nil {
		t.Fatal(err)
	}
	cfg.Init = false
	if _, err := h.requestInstanceIdentity(context.Background(), []byte("dummy-non-csr"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.requestInstanceIdentity(context.Background(), []byte("dummy-non-csr"), true); err != nil {
		t.Fatal(err)
	}
	expected := []string{"/zts/v1/instance", "/zts/v1/instance/example.us-west-2/example/client/" + cfg.PodUID, "/zts/v1/instance"}
	if !reflect.DeepEqual(paths, expected) {
		t.Fatalf("request paths = %v", paths)
	}
}

func TestAWSZTSFailureDoesNotExposeResponseBody(t *testing.T) {
	for _, init := range []bool{true, false} {
		cfg := awsIdentityTestConfig()
		cfg.Init = init
		h := &identityHandler{idCfg: cfg, domain: "example", service: "client",
			awsAttestor: &awsAttestor{role: "example.client", credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return dummyAWSCredentials(), nil })},
			client: zts.NewClient("https://zts.example.com/zts/v1", awsTestTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"code":403,"message":"dummy-private-error-content"}`))}, nil
			})),
		}
		_, err := h.requestInstanceIdentity(context.Background(), []byte("dummy-non-csr"), false)
		if err == nil || strings.Contains(err.Error(), "dummy-private") {
			t.Fatal("expected a sanitized ZTS error")
		}
	}
}

func TestAWSCSROptions(t *testing.T) {
	cfg := awsIdentityTestConfig()
	cfg.PodIP = net.ParseIP("192.0.2.10")
	options, err := PrepareIdentityCsrOptions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if options.Subject.CommonName != "example.client" {
		t.Fatal("wrong CN")
	}
	if !reflect.DeepEqual(options.SANs.DNSNames, []string{"client.example.athenz.cloud"}) {
		t.Fatal("wrong DNS SAN")
	}
	uris := []string{}
	for _, uri := range options.SANs.URIs {
		uris = append(uris, uri.String())
	}
	if !reflect.DeepEqual(uris, []string{"spiffe://example/sa/client", "athenz://instanceid/example.us-west-2/" + cfg.PodUID}) {
		t.Fatalf("URI SANs = %v", uris)
	}
	if len(options.SANs.IPAddresses) != 0 {
		t.Fatal("AWS credential attestation cannot attest a Pod IP")
	}
	// The existing Kubernetes provider continues to request the Pod IP.
	cfg.ServiceCert.CopperArgos = cfg.ServiceCert.AWS
	cfg.ServiceCert.AWS.Use = false
	options, err = PrepareIdentityCsrOptions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(options.SANs.URIs) != 1 || len(options.SANs.IPAddresses) != 1 {
		t.Fatal("Kubernetes CSR behavior changed")
	}
}

func TestAWSWebIdentityRegisterAndRefresh(t *testing.T) {
	t.Run("direct", func(t *testing.T) { checkWebIdentity(t, "") })
	t.Run("assume role", func(t *testing.T) { checkWebIdentity(t, "arn:aws:iam::123456789012:role/example.client") })
}

func checkWebIdentity(t *testing.T, roleARN string) {
	t.Helper()
	id := awsIdentityTestConfig()
	id.AttestationType = config.AWSWebIdentity
	id.AWSWebIdentityAudience = "https://zts.example.com"
	id.AWSRoleARN = roleARN
	calls := 0
	transport := awsTestTransport(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if roleARN != "" && r.Form.Get("Action") == "AssumeRole" {
			if r.Form.Get("RoleArn") != roleARN {
				t.Fatal("unexpected role")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(assumeRoleResponse(1)))}, nil
		}
		if roleARN != "" && r.Header.Get("X-Amz-Security-Token") != "dummy-assumed-session-1" {
			t.Fatal("expected STS request signed by the assumed role")
		}
		calls++
		if r.URL.Host != "sts.us-west-2.amazonaws.com" || r.Form.Get("Action") != "GetWebIdentityToken" ||
			r.Form.Get("Audience.member.1") != id.AWSWebIdentityAudience ||
			r.Form.Get("SigningAlgorithm") != "RS256" || r.Form.Get("DurationSeconds") != "60" {
			t.Fatal("unexpected STS request")
		}
		body := fmt.Sprintf(`<GetWebIdentityTokenResponse><GetWebIdentityTokenResult><WebIdentityToken>dummy-%d</WebIdentityToken></GetWebIdentityTokenResult></GetWebIdentityTokenResponse>`, calls)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	cfg := aws.Config{Region: id.AWSRegion, HTTPClient: &http.Client{Transport: transport},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return dummyAWSCredentials(), nil })}
	checkAWSRequests(t, id, awsAttestorFromConfig(cfg, id), func(data map[string]string, call int) {
		want := map[string]string{"role": "example.client", "commonName": "example.client", "identityToken": fmt.Sprintf("dummy-%d", call)}
		if !reflect.DeepEqual(data, want) {
			t.Fatal("expected only the role, common name and a fresh identity token")
		}
	})
}

func TestAWSWebIdentityNoFallback(t *testing.T) {
	id := awsIdentityTestConfig()
	id.AttestationType = config.AWSWebIdentity
	id.AWSWebIdentityAudience = "example-zts"
	for _, status := range []int{http.StatusForbidden, http.StatusOK} {
		transport := awsTestTransport(func(*http.Request) (*http.Response, error) {
			body := "<GetWebIdentityTokenResponse><GetWebIdentityTokenResult/></GetWebIdentityTokenResponse>"
			if status == http.StatusForbidden {
				body = "<ErrorResponse><Error><Code>AccessDenied</Code><Message>dummy-error</Message></Error></ErrorResponse>"
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		cfg := aws.Config{Region: id.AWSRegion, HTTPClient: &http.Client{Transport: transport},
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return dummyAWSCredentials(), nil })}
		data, err := awsAttestorFromConfig(cfg, id).data(context.Background())
		if err == nil || data != "" || strings.Contains(err.Error(), "dummy-error") {
			t.Fatalf("expected sanitized error and no attestation for HTTP %d", status)
		}
	}
}
