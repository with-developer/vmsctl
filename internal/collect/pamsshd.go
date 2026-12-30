package collect

import (
	"context"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sshd adds the stack and the lockout policy of the SSH server, under "sshd".
// Its PAM service is sshd unless PAMServiceName (OpenSSH 9.8 and later) or,
// before that, the name that the server is started by says otherwise. Of
// several services, of several servers or of Match blocks, one that does not
// lock is taken.
func (r *pamReader) sshd(ctx context.Context, h *hostfs.Host, p *PAM) error {
	services, all := sshdPAMServices(ctx, h)
	const unknown = "which PAM service the SSH server uses is not known"
	for i, service := range services {
		r.odd = nil
		rules, err := r.stack(service, "")
		if err != nil {
			return err
		}
		r.oddStack("sshd", map[string][]string{"lockout.sshd": {"auth", "account"}})
		policy := r.lockout("sshd", service, rules)
		if !policy.Enforced && service != "sshd" {
			if policy.Why == "" && policy.Module == "" {
				policy.Why = "the stack has no pam_faillock or pam_tally2"
			}
			if policy.Why != "" {
				policy.Why = "the SSH server uses the PAM service " + service + ": " + policy.Why
			}
		}
		prev := p.Lockout["sshd"]
		if i > 0 && prev.Enforced && policy.Enforced && !sameLockout(prev, policy) {
			r.unknownField("lockout.sshd", "SSH logins use PAM services with different lockout settings: "+strings.Join(services, ", "))
		}
		if i == 0 || prev.Enforced && !policy.Enforced {
			p.Stacks["sshd"], p.Lockout["sshd"] = asWritten(rules), policy
		}
	}
	if len(services) == 0 {
		r.unknownField("stacks.sshd", unknown)
	}
	if !all && (len(services) == 0 || p.Lockout["sshd"].Enforced) {
		r.unknownField("lockout.sshd", unknown) // one of the others may not lock
	}
	return ctx.Err()
}

func sameLockout(a, b LockoutPolicy) bool {
	return a.Module == b.Module && !slices.ContainsFunc([]string{"deny", "fail_interval", "unlock_time"}, func(key string) bool {
		return a.Settings[key].Value != b.Settings[key].Value
	})
}

// sshdPAMServices returns the PAM services of the SSH servers of the target.
// all is false when there may be others, or when none is known.
func sshdPAMServices(ctx context.Context, h *hostfs.Host) (services []string, all bool) {
	f, err := sshdCollector{}.Collect(ctx, h)
	if err != nil {
		return []string{"sshd"}, false
	}
	server := f.Value.(*SSHD)
	names := strings.Fields(server.Config[sshdPAMService].Value)
	for _, m := range server.Match {
		names = append(names, strings.Fields(m.Settings[sshdPAMService].Value)...) // of the logins that the block is for
	}
	for _, name := range names {
		if name = pamServiceName(name); name != "" && !slices.Contains(services, name) {
			services = append(services, name)
		}
	}
	// Something that was not read can name another one.
	all = f.Complete && !slices.ContainsFunc(slices.Concat(f.Unknown, f.Partial), func(field string) bool {
		return field == "config" || field == "match" || field == "config."+sshdPAMService
	})
	if len(services) == 0 && all {
		services = []string{"sshd"}
	}
	return services, all
}
