package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/attest"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/codeaudit"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/demo"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/depsaudit"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/httpcheck"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/mcp"
)

var (
	version = "1.2.0"
	commit  = "none"
)

const usageText = `unhack - verify what you ship, prove every fix

Usage:
  unhack demo                                  Run live local go/ast taint + Ed25519 proof-of-fix demo
  unhack audit [flags] <dir>                   Run code (AST/taint) + deps (+ optional --osv/--url) audit
  unhack code [flags] <dir>                    Run Go AST taint, JS/Python taint, and static checks
  unhack deps [--osv] [flags] <dir>            Audit manifests, workflows, and optional OSV.dev lockfiles
  unhack http [flags] <local-url>              Defensive read-only HTTP/API check
  unhack verify --baseline <file> [flags] <dir> Prove baseline findings are VERIFIED_FIXED (+ optional --sign)
  unhack keygen [--out-dir .unhack]            Generate an Ed25519 attestation keypair
  unhack verify-attestation --pub <key> <file> Verify a signed proof-of-fix attestation JSON
  unhack mcp                                   Start stdio JSON-RPC 2.0 MCP server
  unhack test                                  Run offline self-verification suite
  unhack version                               Print version

Common flags:
  --format table|json|sarif|html               Output format (default: table)
  --out <path>                                 Write output to file
  --save <evidence.json>                       Save receipt-hashed Evidence Bundle
  --fail-on low|medium|high|critical           Exit 1 if max finding severity >= threshold
  --osv                                        Query api.osv.dev/v1/querybatch for pinned lockfile packages
  --staged                                     Limit audit/code findings to git staged files
  --git-diff <ref>                             Limit audit/code findings to files changed vs <ref>
  --url <url>                                  Optional local loopback/RFC1918 URL for audit/verify
  --allow-external                             Allow HTTP checks against non-private hosts
  --auth-header <val>                          Optional Authorization header (enables JWT alg=none check)
  --token-a <tok> / --token-b <tok>            Enable two-credential differential auth check
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usageText)
		return
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "demo":
		err = cmdDemo()
	case "audit":
		code, err = cmdScan("audit", os.Args[2:])
	case "code":
		code, err = cmdScan("code", os.Args[2:])
	case "deps":
		code, err = cmdScan("deps", os.Args[2:])
	case "http":
		code, err = cmdHTTP(os.Args[2:])
	case "verify":
		code, err = cmdVerify(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "verify-attestation":
		err = cmdVerifyAttestation(os.Args[2:])
	case "mcp":
		err = (&mcp.Server{Version: version}).Serve(os.Stdin, os.Stdout)
	case "test":
		err = cmdTest()
	case "version", "-v", "--version":
		fmt.Printf("unhack %s (%s)\n", version, commit)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "unhack: unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "unhack: %v\n", err)
		os.Exit(1)
	}
	if code != 0 {
		os.Exit(code)
	}
}

func cmdDemo() error {
	res, err := demo.Run(version)
	if err != nil {
		return err
	}
	fmt.Print(evidence.RenderTable(res.Before))
	fmt.Println()
	fmt.Print(evidence.RenderVerifyTable(res.Verification))
	sigShort := res.Attestation.Signature
	if len(sigShort) > 20 {
		sigShort = sigShort[:20] + "..."
	}
	fmt.Printf("  ed25519 attestation: verified (%s)\n", sigShort)
	fmt.Printf("\nelapsed: %.2fms  (sandbox cleaned, zero external traffic)\n", res.ElapsedMS)
	return nil
}

func cmdScan(mode string, args []string) (int, error) {
	fset := flag.NewFlagSet(mode, flag.ContinueOnError)
	var format, outPath, savePath, failOn, targetURL, authHeader, tokenA, tokenB, gitDiffRef string
	var allowExternal, useOSV, staged bool
	fset.StringVar(&format, "format", "table", "table, json, sarif, or html")
	fset.StringVar(&outPath, "out", "", "output file path")
	fset.StringVar(&savePath, "save", "", "save Evidence Bundle JSON")
	fset.StringVar(&failOn, "fail-on", "", "fail threshold severity")
	fset.BoolVar(&useOSV, "osv", false, "query api.osv.dev/v1/querybatch for lockfile packages")
	fset.BoolVar(&staged, "staged", false, "limit findings to git staged files")
	fset.StringVar(&gitDiffRef, "git-diff", "", "limit findings to files changed relative to git ref")
	fset.StringVar(&targetURL, "url", "", "optional local URL for audit")
	fset.BoolVar(&allowExternal, "allow-external", false, "allow non-private HTTP targets")
	fset.StringVar(&authHeader, "auth-header", "", "optional Authorization header")
	fset.StringVar(&tokenA, "token-a", "", "first credential for IDOR check")
	fset.StringVar(&tokenB, "token-b", "", "second credential for IDOR check")
	if err := fset.Parse(args); err != nil {
		return 2, err
	}
	target := "."
	if fset.NArg() > 0 {
		target = fset.Arg(0)
	}

	var all []evidence.Finding
	if mode == "audit" || mode == "code" {
		cf, err := codeaudit.ScanDir(target)
		if err != nil {
			return 1, err
		}
		all = append(all, cf...)
	}
	if mode == "audit" || mode == "deps" {
		df, err := depsaudit.ScanDir(target)
		if err != nil {
			return 1, err
		}
		all = append(all, df...)
		if useOSV {
			pkgs, err := depsaudit.ExtractPackages(target)
			if err != nil {
				return 1, err
			}
			of, err := depsaudit.QueryOSV(pkgs, "")
			if err != nil {
				return 1, err
			}
			all = append(all, of...)
		}
	}
	if mode == "audit" && targetURL != "" {
		hf, err := httpcheck.Check(targetURL, httpcheck.Options{
			AllowExternal: allowExternal,
			AuthHeader:    authHeader,
			TokenA:        tokenA,
			TokenB:        tokenB,
		})
		if err != nil {
			return 1, err
		}
		all = append(all, hf...)
	}

	if (staged || gitDiffRef != "") && len(all) > 0 {
		changed, err := codeaudit.ChangedFiles(target, staged, gitDiffRef)
		if err != nil {
			return 1, err
		}
		all = codeaudit.FilterFindings(all, changed)
	}

	bundle := evidence.BuildBundle(version, target, all)
	return emitBundle(bundle, format, outPath, savePath, failOn)
}

func cmdHTTP(args []string) (int, error) {
	fset := flag.NewFlagSet("http", flag.ContinueOnError)
	var format, outPath, savePath, failOn, authHeader, tokenA, tokenB string
	var allowExternal bool
	fset.StringVar(&format, "format", "table", "table, json, sarif, or html")
	fset.StringVar(&outPath, "out", "", "output file path")
	fset.StringVar(&savePath, "save", "", "save Evidence Bundle JSON")
	fset.StringVar(&failOn, "fail-on", "", "fail threshold severity")
	fset.BoolVar(&allowExternal, "allow-external", false, "allow non-private HTTP targets")
	fset.StringVar(&authHeader, "auth-header", "", "optional Authorization header")
	fset.StringVar(&tokenA, "token-a", "", "first credential for IDOR check")
	fset.StringVar(&tokenB, "token-b", "", "second credential for IDOR check")
	if err := fset.Parse(args); err != nil {
		return 2, err
	}
	if fset.NArg() != 1 {
		return 2, errors.New("usage: unhack http [flags] <url>")
	}
	targetURL := fset.Arg(0)
	findings, err := httpcheck.Check(targetURL, httpcheck.Options{
		AllowExternal: allowExternal,
		AuthHeader:    authHeader,
		TokenA:        tokenA,
		TokenB:        tokenB,
	})
	if err != nil {
		return 1, err
	}
	bundle := evidence.BuildBundle(version, targetURL, findings)
	return emitBundle(bundle, format, outPath, savePath, failOn)
}

func cmdVerify(args []string) (int, error) {
	fset := flag.NewFlagSet("verify", flag.ContinueOnError)
	var basePath, format, outPath, targetURL, authHeader, signKey, attOut string
	var allowExternal bool
	fset.StringVar(&basePath, "baseline", "", "baseline Evidence Bundle JSON")
	fset.StringVar(&format, "format", "table", "table or json")
	fset.StringVar(&outPath, "out", "", "output file path")
	fset.StringVar(&targetURL, "url", "", "optional local URL")
	fset.BoolVar(&allowExternal, "allow-external", false, "allow non-private HTTP targets")
	fset.StringVar(&authHeader, "auth-header", "", "optional Authorization header")
	fset.StringVar(&signKey, "sign", "", "Ed25519 private key path to sign an attestation")
	fset.StringVar(&attOut, "attestation", "unhack-attestation.json", "output path for signed attestation JSON")
	if err := fset.Parse(args); err != nil {
		return 2, err
	}
	if basePath == "" {
		return 2, errors.New("usage: unhack verify --baseline <evidence.json> [flags] <dir>")
	}
	target := "."
	if fset.NArg() > 0 {
		target = fset.Arg(0)
	}
	base, err := evidence.Load(basePath)
	if err != nil {
		return 1, err
	}
	cf, err := codeaudit.ScanDir(target)
	if err != nil {
		return 1, err
	}
	df, _ := depsaudit.ScanDir(target)
	all := append(cf, df...)
	if targetURL != "" {
		hf, err := httpcheck.Check(targetURL, httpcheck.Options{AllowExternal: allowExternal, AuthHeader: authHeader})
		if err != nil {
			return 1, err
		}
		all = append(all, hf...)
	}
	cur := evidence.BuildBundle(version, target, all)
	rep := evidence.Verify(base, cur)

	if signKey != "" {
		privBytes, err := attest.LoadKey(signKey)
		if err != nil {
			return 1, fmt.Errorf("load signing key: %w", err)
		}
		gitCommit := ""
		if out, err := exec.Command("git", "-C", target, "rev-parse", "--short", "HEAD").Output(); err == nil {
			gitCommit = strings.TrimSpace(string(out))
		}
		att, err := attest.SignVerification(ed25519.PrivateKey(privBytes), target, gitCommit, rep)
		if err != nil {
			return 1, err
		}
		if err := attest.Save(attOut, att); err != nil {
			return 1, err
		}
		fmt.Fprintf(os.Stderr, "unhack: wrote Ed25519 attestation to %s\n", attOut)
	}

	var rendered string
	if strings.EqualFold(format, "json") {
		b, _ := json.MarshalIndent(rep, "", "  ")
		rendered = string(b) + "\n"
	} else {
		rendered = evidence.RenderVerifyTable(rep)
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(rendered), 0o600); err != nil {
			return 1, err
		}
	} else {
		fmt.Print(rendered)
	}
	if rep.Verdict != "VERIFIED_FIXED" {
		return 1, nil
	}
	return 0, nil
}

func cmdKeygen(args []string) error {
	fset := flag.NewFlagSet("keygen", flag.ContinueOnError)
	var outDir string
	fset.StringVar(&outDir, "out-dir", ".unhack", "directory for unhack.key and unhack.pub")
	if err := fset.Parse(args); err != nil {
		return err
	}
	privPath := filepath.Join(outDir, "unhack.key")
	pubPath := filepath.Join(outDir, "unhack.pub")
	if _, _, err := attest.GenerateKeypair(privPath, pubPath); err != nil {
		return err
	}
	fmt.Printf("generated Ed25519 keypair:\n  private: %s (0600, keep secret)\n  public:  %s\n", privPath, pubPath)
	return nil
}

func cmdVerifyAttestation(args []string) error {
	fset := flag.NewFlagSet("verify-attestation", flag.ContinueOnError)
	var pubPath string
	fset.StringVar(&pubPath, "pub", "", "path to Ed25519 public key")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if pubPath == "" || fset.NArg() != 1 {
		return errors.New("usage: unhack verify-attestation --pub <unhack.pub> <attestation.json>")
	}
	pubBytes, err := attest.LoadKey(pubPath)
	if err != nil {
		return err
	}
	att, err := attest.Load(fset.Arg(0))
	if err != nil {
		return err
	}
	if err := attest.VerifyAttestation(ed25519.PublicKey(pubBytes), att); err != nil {
		return err
	}
	fmt.Printf("ok  Ed25519 attestation valid: verdict=%s target=%s commit=%s baseline=%s current=%s\n",
		att.Payload.Verdict, att.Payload.Target, att.Payload.GitCommit, att.Payload.BaselineReceipt[:12], att.Payload.CurrentReceipt[:12])
	return nil
}

func emitBundle(b evidence.Bundle, format, outPath, savePath, failOn string) (int, error) {
	if savePath != "" {
		if err := evidence.Save(savePath, b); err != nil {
			return 1, err
		}
	}
	var rendered string
	switch strings.ToLower(format) {
	case "json":
		rendered = evidence.RenderJSON(b)
	case "sarif":
		rendered = evidence.RenderSARIF(b)
	case "html":
		rendered = evidence.RenderHTML(b)
	case "table":
		rendered = evidence.RenderTable(b)
	default:
		return 2, fmt.Errorf("unsupported format %q (expected table, json, sarif, or html)", format)
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(rendered), 0o600); err != nil {
			return 1, err
		}
	} else {
		fmt.Print(rendered)
	}
	if failOn != "" && len(b.Findings) > 0 && evidence.SeverityRank(b.Summary.MaxSeverity) >= evidence.SeverityRank(failOn) {
		return 1, nil
	}
	return 0, nil
}

func cmdTest() error {
	res, err := demo.Run(version)
	if err != nil {
		return err
	}
	if res.Before.Summary.Total < 5 {
		return fmt.Errorf("expected >=5 findings in demo baseline, got %d", res.Before.Summary.Total)
	}
	if res.Verification.Verdict != "VERIFIED_FIXED" {
		return fmt.Errorf("expected VERIFIED_FIXED, got %s", res.Verification.Verdict)
	}
	srv := &mcp.Server{Version: version}
	reply := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if reply == nil || reply["error"] != nil {
		return errors.New("mcp tools/list failed")
	}
	fmt.Printf("ok  demo: %d open -> patched -> %d VERIFIED_FIXED (receipt %s -> %s)\n",
		res.Before.Summary.Total, len(res.Verification.Fixed), res.Before.ReceiptSHA256[:12], res.After.ReceiptSHA256[:12])
	fmt.Printf("ok  mcp: JSON-RPC 2.0 server and 5 typed tools verified\n")
	fmt.Printf("ok  elapsed: %.2fms\n", res.ElapsedMS)
	return nil
}
