//go:build ignore

// Verify the Go linker output from the site worker without executing it.
package main

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

const repo = "github.com/zasp-ai/zasp-sec/"
const module = repo + "services/platform"

// These are callable paths in the binary, including the ordinary discovery
// outbox, safe action processor and both one-shot projection initializers.
var required = []string{
	"main.main",
	"main.buildSiteWorkerRuntime",
	"main.composeInstalledWorkerRuntime",
	"main.(*schedulerProcessor).RunOnce",
	"main.(*discoveryProcessor).RunOnce",
	"main.(*outboxProcessor).RunOnce",
	"main.registerDiscoveryHandlers",
	"main.newProductionRiskProjection",
	"main.newProductionSearchProjection",
	"main.newProductionGraphProjection",
	"main.runProductionProjectionInit",
	"main.(*securityAgentActionProcessor).RunOnce",
}

// The linker keeps some schema fingerprints, availability checks and inventory
// metadata alongside executable roles. Any such function needs its own
// exception. Entire orchestration and offensive package namespaces are closed.
var sensitive = regexp.MustCompile(`(?i)red.?team|attack.?lab|retest|plan(?:ner|ning)|single.?test|ordered.?test|test.?selector|remediat|fullworker|buildWorkerRuntimeWithIO|composeWorkerRuntimeWithIO|productionWorkerIO|runProductionRecoveryJob`)

func needsApproval(name, role string) bool {
	if strings.HasPrefix(name, "main.") {
		return role != "worker" || sensitive.MatchString(name)
	}
	return strings.HasPrefix(name, "services/platform/orchestration.") ||
		strings.HasPrefix(name, "services/platform/apiserver.(*PostgresJSONDatabase).") ||
		strings.HasPrefix(name, "services/platform/apiserver.(*DiscoveryRepository).") ||
		strings.HasPrefix(name, "services/platform/authorization.(*WorkerExecutor).") ||
		role == "reconciler" && strings.HasPrefix(name, "services/platform/authorization.") ||
		sensitive.MatchString(name)
}

type artifact struct {
	role, executable, tag string
	required              []string
}

var artifacts = []artifact{
	{"worker", "agentsec-worker", "siteworker", required},
	{"reconciler", "cmd/zasp-authorization-reconcile", "siteworker", []string{"main.main", "main.run", "services/platform/authorization.Reconcile"}},
	{"healthcheck", "cmd/zasp-healthcheck", "", []string{"main.main", "main.check"}},
}

type policy struct {
	modules, sources, functions, stubs map[string]bool
}

func readPolicies(path string) (map[string]policy, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	policies := map[string]policy{}
	for _, a := range artifacts {
		policies[a.role] = policy{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
	}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		row := strings.TrimSpace(lines.Text())
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		fields := strings.Fields(row)
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid scope entry %q", row)
		}
		for _, role := range strings.Split(fields[1], ",") {
			p, ok := policies[role]
			if !ok {
				return nil, fmt.Errorf("unknown artifact in scope entry %q", row)
			}
			item := fields[2]
			var items map[string]bool
			switch fields[0] {
			case "module":
				items = p.modules
			case "source":
				items = p.sources
			case "function":
				items = p.functions
			case "reject-stub":
				items = p.stubs
			default:
				return nil, fmt.Errorf("unknown scope entry %q", row)
			}
			if items[item] {
				return nil, fmt.Errorf("duplicate scope entry %q", row)
			}
			items[item] = true
		}
	}
	return policies, lines.Err()
}

func checkBuild(path string, machine elf.Machine, p policy, a artifact) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return err
	}
	settings := map[string]string{}
	for _, entry := range info.Settings {
		settings[entry.Key] = entry.Value
	}
	arch := settings["GOARCH"]
	if info.Main.Path != module || info.Path != module+"/"+a.executable ||
		settings["-tags"] != a.tag || settings["GOOS"] != "linux" ||
		settings["-buildmode"] != "exe" || settings["-compiler"] != "gc" ||
		settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" ||
		!(arch == "amd64" && machine == elf.EM_X86_64 || arch == "arm64" && machine == elf.EM_AARCH64) {
		return fmt.Errorf("unexpected site worker toolchain, build profile or architecture")
	}
	for _, dep := range info.Deps {
		// Go module versions and checksums come from the locked build. An
		// additional module would expand the code available to this profile.
		if !p.modules[dep.Path] {
			return fmt.Errorf("unreviewed site worker module %s", dep.Path)
		}
		if dep.Replace != nil && !(dep.Path == repo+"services/health" && dep.Replace.Path == "../health") {
			return fmt.Errorf("unexpected site worker replacement for module %s", dep.Path)
		}
	}
	return nil
}

// An OCI label is separate from the version the running worker reports.
// Follow the Go string header assigned by -X main.buildVersion. The symbol
// table and file-backed segments are read as data; no target code runs.
func checkCommit(binary *elf.File, expected string) error {
	if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(expected) {
		return fmt.Errorf("expected source commit must be 40 lowercase hexadecimal characters")
	}
	symbols, err := binary.Symbols()
	if err != nil {
		return fmt.Errorf("cannot inspect worker version symbol: %w", err)
	}
	var address uint64
	for _, sym := range symbols {
		if sym.Name == "main.buildVersion" {
			if address != 0 || sym.Size != 16 || elf.ST_TYPE(sym.Info) != elf.STT_OBJECT {
				return fmt.Errorf("unexpected worker version symbol")
			}
			address = sym.Value
		}
	}
	readAt := func(addr uint64, result []byte) error {
		for _, prog := range binary.Progs {
			if prog.Type != elf.PT_LOAD || addr < prog.Vaddr {
				continue
			}
			start := addr - prog.Vaddr
			if start <= prog.Filesz && uint64(len(result)) <= prog.Filesz-start {
				_, err := io.ReadFull(io.NewSectionReader(prog.ReaderAt, int64(start), int64(len(result))), result)
				return err
			}
		}
		return fmt.Errorf("worker version points outside a loadable segment")
	}
	var header [16]byte
	if address == 0 {
		return fmt.Errorf("missing worker version symbol")
	}
	if err := readAt(address, header[:]); err != nil {
		return err
	}
	if binary.ByteOrder.Uint64(header[8:]) != uint64(len(expected)) {
		return fmt.Errorf("worker was not linked with the expected source commit")
	}
	version := make([]byte, len(expected))
	if err := readAt(binary.ByteOrder.Uint64(header[:8]), version); err != nil {
		return err
	}
	if string(version) != expected {
		return fmt.Errorf("embedded worker version differs from the expected source commit")
	}
	return nil
}

// Go 1.26's file table includes source files for linked functions and inline
// frames. Its NUL-separated function-name table includes inline callees as
// well. Function entry points alone would miss a fully inlined forbidden call.
func inspect(path string, p policy, a artifact, architecture *elf.Machine) error {
	binary, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer binary.Close()
	if binary.Type != elf.ET_EXEC || binary.Class != elf.ELFCLASS64 || binary.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("expected a 64-bit Linux Go executable")
	}
	for _, segment := range binary.Progs {
		if segment.Type == elf.PT_INTERP || segment.Type == elf.PT_DYNAMIC {
			return fmt.Errorf("site worker must be statically linked")
		}
	}
	if *architecture != elf.EM_NONE && binary.Machine != *architecture {
		return fmt.Errorf("image binaries target different architectures")
	}
	*architecture = binary.Machine
	if err := checkBuild(path, binary.Machine, p, a); err != nil {
		return err
	}
	if expected, supplied := os.LookupEnv("EXPECTED_SITE_WORKER_COMMIT"); a.role == "worker" && supplied {
		if err := checkCommit(binary, expected); err != nil {
			return err
		}
	}
	pcln, code := binary.Section(".gopclntab"), binary.Section(".text")
	if pcln == nil || code == nil {
		return fmt.Errorf("missing Go linker tables")
	}
	data, err := pcln.Data()
	if err != nil {
		return err
	}
	order := binary.ByteOrder
	if len(data) < 72 || order.Uint32(data[:4]) != 0xfffffff1 || data[7] != 8 {
		return fmt.Errorf("unsupported Go line-table format")
	}
	nameStart, nameEnd := order.Uint64(data[32:40]), order.Uint64(data[40:48])
	if nameStart < 72 || nameStart >= nameEnd || nameEnd > uint64(len(data)) || data[nameEnd-1] != 0 {
		return fmt.Errorf("invalid Go function-name table")
	}
	lines, err := gosym.NewTable(nil, gosym.NewLineTable(data, code.Addr))
	if err != nil {
		return err
	}

	var unexpected []string
	commandFiles := 0
	for file := range lines.Files {
		if local, ok := strings.CutPrefix(file, repo); ok {
			if !p.sources[local] {
				unexpected = append(unexpected, "source "+local)
			}
			if strings.HasPrefix(local, "services/platform/"+a.executable+"/") {
				commandFiles++
			}
		}
	}
	if commandFiles == 0 {
		return fmt.Errorf("could not identify local worker sources")
	}
	seen := map[string]bool{}
	pending := data[nameStart:nameEnd]
	for len(pending) != 0 {
		var nameBytes []byte
		nameBytes, pending, _ = bytes.Cut(pending, []byte{0})
		name := string(nameBytes)
		local, qualified := strings.CutPrefix(name, repo)
		if !qualified {
			if !strings.HasPrefix(name, "main.") {
				continue
			}
			local = name
		}
		seen[local] = true
		if needsApproval(local, a.role) && !p.functions[local] && !p.stubs[local] {
			unexpected = append(unexpected, "function "+local)
		}
	}
	for _, name := range a.required {
		if !seen[name] {
			return fmt.Errorf("site worker is missing required role function %s", name)
		}
	}
	if len(unexpected) != 0 {
		sort.Strings(unexpected)
		return fmt.Errorf("unreviewed site worker code:\n%s", strings.Join(unexpected, "\n"))
	}
	return checkRejectStubs(path, lines, p.stubs, seen)
}

// Some shared interfaces keep method bodies in the ELF even when the site
// build always returns an authorization error. Confirm that each surviving
// body contains only register/return-value setup and a single return. Calls,
// branches and system calls would mean that an operation can perform work.
func checkRejectStubs(path string, lines *gosym.Table, stubs, seen map[string]bool) error {
	var symbols []string
	for name := range stubs {
		qualified := repo + name
		if !seen[name] {
			continue
		}
		if lines.LookupFunc(qualified) == nil {
			return fmt.Errorf("retained authorization stub %s has no auditable body", name)
		}
		symbols = append(symbols, regexp.QuoteMeta(qualified))
	}
	if len(symbols) == 0 {
		return nil
	}
	pattern := "^(" + strings.Join(symbols, "|") + ")$"
	raw, err := exec.Command("go", "tool", "objdump", "-s", pattern, path).Output()
	if err != nil {
		return fmt.Errorf("cannot inspect authorization stubs: %w", err)
	}
	ops := strings.Fields("ADD ADDQ ADRP EOR LDP LEAQ MOVB MOVD MOVD.W MOVL MOVQ MOVUPS POPQ PUSHQ STP SUB SUBQ XORL RET")
	allowed := map[string]bool{}
	for _, op := range ops {
		allowed[op] = true
	}
	returns := map[string]int{}
	current := ""
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		case fields[0] == "TEXT" && len(fields) >= 2:
			current = fields[1]
			returns[current] = 0
		case len(fields) >= 4 && returns[current] == 1 && fields[2] == "00000000" && fields[3] == "?":
			// Go aligns ARM64 text with zero words after the terminal RET.
			continue
		case current == "" || len(fields) < 4 || !allowed[fields[3]]:
			return fmt.Errorf("authorization stub contains unexpected instruction: %s", line)
		case fields[3] == "RET":
			returns[current]++
		}
	}
	if len(returns) != len(symbols) {
		return fmt.Errorf("authorization stub disassembly is incomplete")
	}
	for name, count := range returns {
		if count != 1 {
			return fmt.Errorf("authorization stub %s has %d returns", name, count)
		}
	}
	return nil
}

func main() {
	if len(os.Args) != 2+len(artifacts) {
		fmt.Fprintln(os.Stderr, "usage: verify-site-worker <scope> <worker ELF> <reconciler ELF> <healthcheck ELF>")
		os.Exit(2)
	}
	policies, err := readPolicies(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var machine elf.Machine
	for i, a := range artifacts {
		if err := inspect(os.Args[i+2], policies[a.role], a, &machine); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", a.role, err)
			os.Exit(1)
		}
	}
	fmt.Println("Verified the site worker, authorization reconciler and healthcheck ELF profiles and linked code.")
}
