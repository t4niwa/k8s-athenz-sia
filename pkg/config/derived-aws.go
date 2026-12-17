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
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
)

var (
	awsRegionPattern       = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[0-9]+$`)
	awsIdentityNamePattern = regexp.MustCompile(`^(?:[a-z0-9_][a-z0-9_-]*\.)*[a-z0-9_][a-z0-9_-]*$`)
	awsServiceNamePattern  = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]*$`)
	awsAccountIDPattern    = regexp.MustCompile(`^[0-9]{12}$`)
	awsInstanceIDPattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$`)
)

const AWSWebIdentity = "aws-web-identity"

func (idCfg *IdentityConfig) derivedAWSConfig() error {
	if idCfg.AWSWebIdentityAudience != "" && idCfg.AttestationType != AWSWebIdentity {
		return fmt.Errorf("AWS_WEB_IDENTITY_AUDIENCE requires ATTESTATION_TYPE=aws-web-identity")
	}
	switch idCfg.AttestationType {
	case "", "kubernetes":
		return nil
	case AWSWebIdentity:
		aud := idCfg.AWSWebIdentityAudience
		if aud == "" || strings.TrimSpace(aud) != aud {
			return fmt.Errorf("aws-web-identity requires AWS_WEB_IDENTITY_AUDIENCE without leading or trailing whitespace")
		}
	case "aws":
	default:
		return fmt.Errorf("Invalid ATTESTATION_TYPE: use kubernetes, aws or aws-web-identity")
	}
	if !awsRegionPattern.MatchString(idCfg.AWSRegion) {
		return fmt.Errorf("AWS attestation requires AWS_REGION or --aws-region, for example us-west-2")
	}
	if idCfg.athenzDomain == "" {
		return fmt.Errorf("AWS attestation requires ATHENZ_DOMAIN or --athenz-domain")
	}
	domain := idCfg.athenzPrefix + idCfg.athenzDomain + idCfg.athenzSuffix
	service := idCfg.athenzService
	if service == "" {
		service = idCfg.ServiceAccount
	}
	if !awsIdentityNamePattern.MatchString(domain) || !awsServiceNamePattern.MatchString(service) {
		return fmt.Errorf("AWS attestation requires valid Athenz domain and service names; set ATHENZ_DOMAIN and use a service name without the domain in ATHENZ_SERVICE or SERVICEACCOUNT")
	}
	if !awsInstanceIDPattern.MatchString(idCfg.PodUID) {
		return fmt.Errorf("AWS attestation requires POD_UID with 2 to 64 letters, digits, hyphens or underscores")
	}
	endpoint, err := url.Parse(idCfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return fmt.Errorf("AWS attestation requires an HTTPS ZTS endpoint without user information, query or fragment")
	}
	if idCfg.providerService == "" {
		idCfg.providerService = domain + "." + idCfg.AWSRegion
	}
	if !awsIdentityNamePattern.MatchString(idCfg.providerService) {
		return fmt.Errorf("AWS attestation requires a valid PROVIDER_SERVICE")
	}
	if idCfg.DNSSuffix == "" || strings.ContainsAny(idCfg.DNSSuffix, " /\\:\t\n") {
		return fmt.Errorf("AWS attestation requires a DNS_SUFFIX without whitespace or URL components")
	}
	identity := domain + "." + service
	if idCfg.AWSRoleARN != "" {
		role, err := arn.Parse(idCfg.AWSRoleARN)
		if err != nil || role.Service != "iam" || role.Region != "" || !awsAccountIDPattern.MatchString(role.AccountID) || !strings.HasPrefix(role.Resource, "role/") || filepath.Base(role.Resource) != identity {
			return fmt.Errorf("AWS_SERVICE_ROLE_ARN must identify an IAM role named %s", identity)
		}
	}
	if idCfg.keyFile == "" {
		idCfg.keyFile = filepath.Join("/var/lib/sia/keys", identity+".key.pem")
	}
	if idCfg.certFile == "" {
		idCfg.certFile = filepath.Join("/var/lib/sia/certs", identity+".cert.pem")
	}
	if !idCfg.refreshConfigured {
		idCfg.Refresh = 15 * time.Minute
	}
	if idCfg.Refresh <= 0 {
		return fmt.Errorf("AWS attestation requires a positive REFRESH_INTERVAL")
	}
	return nil
}
