package dsl

import (
	"fmt"
	"maps"
	"strings"

	"github.com/miekg/dns"
	dslbase "github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// ForOptions binds network helpers to trusted execution state, not template data.
func ForOptions(options *types.Options) map[string]govaluate.ExpressionFunction {
	if options == nil {
		return HelperFunctions
	}
	functions := maps.Clone(HelperFunctions)
	functions["resolve"] = resolveWithOptions(options)
	return functions
}

func resolveWithOptions(options *types.Options) govaluate.ExpressionFunction {
	return func(args ...interface{}) (interface{}, error) {
		if len(args) == 0 || len(args) > 2 {
			return nil, dslbase.ErrInvalidDslFunction
		}
		format := "4"
		if len(args) > 1 {
			format = strings.ToLower(types.ToString(args[1]))
		}
		typesByName := map[string]uint16{
			"4": dns.TypeA, "a": dns.TypeA, "6": dns.TypeAAAA, "aaaa": dns.TypeAAAA,
			"cname": dns.TypeCNAME, "ns": dns.TypeNS, "txt": dns.TypeTXT,
			"srv": dns.TypeSRV, "ptr": dns.TypePTR, "mx": dns.TypeMX,
			"soa": dns.TypeSOA, "caa": dns.TypeCAA,
		}
		dnsType, ok := typesByName[format]
		if !ok {
			return nil, fmt.Errorf("invalid dns type")
		}
		if options.ControlledContext != nil {
			if err := options.ControlledContext.Err(); err != nil {
				return nil, err
			}
		}
		if options.ControlledDialContext == nil {
			if err := dnsclientpool.Init(options); err != nil {
				return nil, err
			}
		}
		client, err := dnsclientpool.Get(options, &dnsclientpool.Configuration{})
		if err != nil {
			return nil, err
		}
		// Controlled clients are not pooled. Close interrupts pending I/O and
		// releases their cancellation hooks after each expression evaluation.
		if options.ControlledDialContext != nil {
			defer client.Close()
		}
		response, err := client.Query(types.ToString(args[0]), dnsType)
		if err != nil {
			return nil, err
		}
		values := map[uint16][]string{
			dns.TypeA: response.A, dns.TypeAAAA: response.AAAA,
			dns.TypeCNAME: response.CNAME, dns.TypeNS: response.NS,
			dns.TypeTXT: response.TXT, dns.TypeSRV: response.SRV,
			dns.TypePTR: response.PTR, dns.TypeMX: response.MX,
			dns.TypeCAA: response.CAA, dns.TypeSOA: response.GetSOARecords(),
		}
		if first, found := sliceutil.FirstNonZero(values[dnsType]); found {
			return first, nil
		}
		return "", fmt.Errorf("no records found")
	}
}
