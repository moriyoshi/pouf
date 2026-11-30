// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var azureEFIVersion = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
var azureEFIVendor = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var azureEFIUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var azureEFIKernelArg = regexp.MustCompile(`^[A-Za-z0-9_.,:/@%+=-]+$`)

// Kernel arguments are emitted into a GRUB command, so accept only simple
// unquoted tokens without command separators or variable expansion.
func azureEFIKernelArgs(value string) (string, error) {
	if len(value) > 4096 {
		return "", fmt.Errorf("ARM64 EFI kernel arguments exceed 4096 bytes")
	}
	for _, r := range value {
		if r < 32 || r > 126 {
			return "", fmt.Errorf("invalid ARM64 EFI kernel arguments")
		}
	}
	args := strings.Fields(value)
	for _, arg := range args {
		if !azureEFIKernelArg.MatchString(arg) {
			return "", fmt.Errorf("invalid ARM64 EFI kernel argument %q", arg)
		}
	}
	return strings.Join(args, " "), nil
}

type azureEFIPartition struct {
	Node  string `json:"node"`
	Start uint64 `json:"start"`
	Size  uint64 `json:"size"`
	Type  string `json:"type"`
	UUID  string `json:"uuid"`
}

// Select only when the GPT offers one unambiguous Linux root candidate.
// A caller can explicitly select other partition types or resolve ambiguity.
func azureEFIRootPartition(raw string, partitions []azureEFIPartition, requested int) (*azureEFIPartition, error) {
	if requested < 0 || requested > 4096 {
		return nil, fmt.Errorf("invalid ARM64 EFI root partition")
	}
	var root *azureEFIPartition
	for i := range partitions {
		p := &partitions[i]
		suffix := strings.TrimPrefix(p.Node, raw)
		number, err := strconv.Atoi(suffix)
		if err != nil || number < 1 || number > 4096 || p.Node != raw+strconv.Itoa(number) {
			return nil, fmt.Errorf("invalid guest GPT partition node %q", p.Node)
		}
		if requested != 0 {
			if number == requested {
				if root != nil {
					return nil, fmt.Errorf("duplicate root partition %d", requested)
				}
				root = p
			}
			continue
		}
		if strings.EqualFold(p.Type, "0fc63daf-8483-4772-8e79-3d69d8477de4") || strings.EqualFold(p.Type, "b921b045-1df0-41c3-af44-4c6f280d3fae") {
			if root != nil {
				return nil, fmt.Errorf("multiple Linux root candidates; specify --azure-arm64-tcg-root-partition")
			}
			root = p
		}
	}
	if root == nil {
		return nil, fmt.Errorf("no matching Linux root partition; specify --azure-arm64-tcg-root-partition")
	}
	return root, nil
}

// prepareAzureARM64EFI makes a separate boot volume from a private raw guest
// disk. It supports the tested Debian-style ext4/GPT layout only. The caller
// owns the output and must validate the generated GPT before launching QEMU.
// Intermediate copies, including the guest root partition, are staged in a
// private directory under workRoot (the run directory), not the host /tmp.
func prepareAzureARM64EFI(ctx context.Context, workRoot, raw, output, version, vendor, kernelArgs string, rootPartition int) (string, error) {
	if rootPartition < 0 || rootPartition > 4096 {
		return "", fmt.Errorf("invalid ARM64 EFI root partition")
	}
	kernelArgs, err := azureEFIKernelArgs(kernelArgs)
	if err != nil {
		return "", err
	}
	if version != "" && !azureEFIVersion.MatchString(version) {
		return "", fmt.Errorf("invalid ARM64 EFI kernel version")
	}
	if vendor != "" && !azureEFIVendor.MatchString(vendor) {
		return "", fmt.Errorf("invalid ARM64 EFI vendor")
	}
	for _, name := range []string{"sfdisk", "dd", "debugfs", "sgdisk", "mcopy", "mmd"} {
		if _, err := exec.LookPath(name); err != nil {
			return "", fmt.Errorf("EFI preparation requires %s: %w", name, err)
		}
	}
	if workRoot == "" {
		return "", fmt.Errorf("EFI preparation requires a work directory")
	}
	work, err := os.MkdirTemp(workRoot, "arm64-efi-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	run := func(name string, args ...string) ([]byte, error) {
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stdout = &cappedWriter{w: &stdout, remaining: 4 << 20}
		cmd.Stderr = &cappedWriter{w: &stderr, remaining: 64 << 10}
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
		}
		return stdout.Bytes(), nil
	}
	stat, err := os.Stat(raw)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() <= 0 || stat.Size()%512 != 0 {
		return "", fmt.Errorf("invalid private raw disk")
	}
	data, err := run("sfdisk", "--json", raw)
	if err != nil {
		return "", err
	}
	var layout struct {
		Table struct {
			Label      string              `json:"label"`
			SectorSize uint64              `json:"sectorsize"`
			Partitions []azureEFIPartition `json:"partitions"`
		} `json:"partitiontable"`
	}
	if err := json.Unmarshal(data, &layout); err != nil {
		return "", fmt.Errorf("parse guest GPT: %w", err)
	}
	if layout.Table.Label != "gpt" || (layout.Table.SectorSize != 0 && layout.Table.SectorSize != 512) || len(layout.Table.Partitions) == 0 || len(layout.Table.Partitions) > 4096 {
		return "", fmt.Errorf("EFI preparation requires a 512-byte-sector GPT")
	}
	sectors := uint64(stat.Size() / 512)
	var esp *azureEFIPartition
	for i := range layout.Table.Partitions {
		p := &layout.Table.Partitions[i]
		if p.Start == 0 || p.Size == 0 || p.Start >= sectors || p.Size > sectors-p.Start {
			return "", fmt.Errorf("guest GPT partition outside disk")
		}
		for j := 0; j < i; j++ {
			q := &layout.Table.Partitions[j]
			if p.Start < q.Start+q.Size && q.Start < p.Start+p.Size {
				return "", fmt.Errorf("overlapping guest GPT partitions")
			}
		}
		if strings.EqualFold(p.Type, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b") {
			if esp != nil {
				return "", fmt.Errorf("multiple EFI partitions")
			}
			esp = p
		}
	}
	root, err := azureEFIRootPartition(raw, layout.Table.Partitions, rootPartition)
	if err != nil {
		return "", err
	}
	if esp == nil || root == esp || !azureEFIUUID.MatchString(root.UUID) {
		return "", fmt.Errorf("EFI preparation requires a root partition with a valid UUID and one separate EFI partition")
	}
	rootPath := filepath.Join(work, "root.raw")
	if _, err := run("dd", "if="+raw, "of="+rootPath, "bs=4M", "skip="+strconv.FormatUint(root.Start*512, 10), "count="+strconv.FormatUint(root.Size*512, 10), "iflag=skip_bytes,count_bytes", "conv=sparse", "status=none"); err != nil {
		return "", err
	}
	list, err := run("debugfs", "-R", "ls -p /boot", rootPath)
	if err != nil {
		return "", err
	}
	files, err := azureEFIDebugfsFiles(list, 4096, 1<<30, 4<<30)
	if err != nil {
		return "", fmt.Errorf("list guest /boot: %w", err)
	}
	if version == "" {
		var candidates []string
		for name := range files {
			if strings.HasPrefix(name, "vmlinuz-") {
				v := strings.TrimPrefix(name, "vmlinuz-")
				if azureEFIVersion.MatchString(v) && files["initrd.img-"+v] {
					candidates = append(candidates, v)
				}
			}
		}
		if len(candidates) != 1 {
			return "", fmt.Errorf("EFI preparation found %d matching kernels; specify --azure-arm64-tcg-kernel-version", len(candidates))
		}
		version = candidates[0]
	}
	for _, entry := range []struct{ source, target string }{{"vmlinuz-" + version, "vmlinuz"}, {"initrd.img-" + version, "initrd"}} {
		if !files[entry.source] {
			return "", fmt.Errorf("guest boot file %s is missing or not regular", entry.source)
		}
		path := filepath.Join(work, entry.target)
		if _, err := run("debugfs", "-R", "dump /boot/"+entry.source+" "+path, rootPath); err != nil {
			return "", err
		}
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 1<<30 {
			return "", fmt.Errorf("invalid extracted guest boot file %s", entry.source)
		}
	}
	list, err = run("debugfs", "-R", "ls -p /boot/grub/arm64-efi", rootPath)
	if err != nil {
		return "", err
	}
	modules, err := azureEFIDebugfsFiles(list, 4096, 16<<20, 256<<20)
	if err != nil || !modules["linux.mod"] {
		return "", fmt.Errorf("guest ARM64 boot modules missing or unsupported: %v", err)
	}
	moduleDir := filepath.Join(work, "arm64-efi")
	if err := os.Mkdir(moduleDir, 0700); err != nil {
		return "", err
	}
	for name := range modules {
		if _, err := run("debugfs", "-R", "dump /boot/grub/arm64-efi/"+name+" "+filepath.Join(moduleDir, name), rootPath); err != nil {
			return "", err
		}
		st, err := os.Stat(filepath.Join(moduleDir, name))
		if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
			return "", fmt.Errorf("invalid extracted boot module %s", name)
		}
	}
	if esp.Start+esp.Size > uint64(^uint64(0)>>1)/512-2048 {
		return "", fmt.Errorf("EFI partition offset too large")
	}
	generated := filepath.Join(work, "efi.raw")
	f, err := os.OpenFile(generated, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	err = f.Truncate(int64((esp.Start + esp.Size + 2048) * 512))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if _, err := run("sgdisk", "--clear", fmt.Sprintf("--new=15:%d:%d", esp.Start, esp.Start+esp.Size-1), "--typecode=15:ef00", generated); err != nil {
		return "", err
	}
	if _, err := run("dd", "if="+raw, "of="+generated, "bs=4M", "skip="+strconv.FormatUint(esp.Start*512, 10), "seek="+strconv.FormatUint(esp.Start*512, 10), "count="+strconv.FormatUint(esp.Size*512, 10), "iflag=skip_bytes,count_bytes", "oflag=seek_bytes", "conv=notrunc,sparse", "status=none"); err != nil {
		return "", err
	}
	drive := generated + "@@" + strconv.FormatUint(esp.Start*512, 10)
	if vendor == "" {
		var found []string
		for _, candidate := range []string{"debian", "ubuntu"} {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if _, err := run("mcopy", "-i", drive, "::/EFI/"+candidate+"/grubaa64.efi", filepath.Join(work, candidate+".efi")); err == nil {
				found = append(found, candidate)
			}
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if len(found) != 1 {
			return "", fmt.Errorf("EFI preparation found %d supported loader vendors; specify --azure-arm64-tcg-efi-vendor", len(found))
		}
		vendor = found[0]
	}
	config := filepath.Join(work, "grub.cfg")
	content := "search --no-floppy --file --set=root /vmlinuz\nset prefix=($root)/boot/grub\ninsmod linux\nlinux /vmlinuz root=PARTUUID=" + strings.ToLower(root.UUID) + " ro console=ttyAMA0"
	if kernelArgs != "" {
		content += " " + kernelArgs
	}
	content += "\ninitrd /initrd\nboot\n"
	if err := os.WriteFile(config, []byte(content), 0600); err != nil {
		return "", err
	}
	if _, err := run("mmd", "-i", drive, "::/boot", "::/boot/grub"); err != nil {
		return "", err
	}
	if _, err := run("mcopy", "-s", "-i", drive, moduleDir, "::/boot/grub/"); err != nil {
		return "", err
	}
	if _, err := run("mcopy", "-i", drive, filepath.Join(work, "vmlinuz"), filepath.Join(work, "initrd"), "::/"); err != nil {
		return "", err
	}
	if _, err := run("mcopy", "-o", "-i", drive, config, "::/EFI/"+vendor+"/grub.cfg"); err != nil {
		return "", err
	}
	if _, err := run("mcopy", "-o", "-i", drive, "::/EFI/"+vendor+"/grubaa64.efi", "::/EFI/BOOT/grubaa64.efi"); err != nil {
		return "", err
	}
	out, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(output)
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(output)
		}
	}()
	if _, err := run("dd", "if="+generated, "of="+output, "bs=4M", "conv=sparse", "status=none"); err != nil {
		return "", err
	}
	keep = true
	return version, nil
}

// debugfs -p output is slash-delimited. Only flat, plainly named regular files
// are extracted, so guest filenames cannot become host paths or commands.
func azureEFIDebugfsFiles(data []byte, limit int, maxFile, maxTotal uint64) (map[string]bool, error) {
	files := make(map[string]bool)
	var total uint64
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "/")
		if len(parts) != 8 || parts[0] != "" || parts[7] != "" {
			return nil, fmt.Errorf("malformed directory entry")
		}
		name := parts[5]
		if name == "." || name == ".." {
			continue
		}
		if !azureEFIVersion.MatchString(name) || len(files) >= limit {
			return nil, fmt.Errorf("unsupported directory entry")
		}
		mode, err := strconv.ParseUint(parts[2], 8, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid directory entry mode")
		}
		if mode&0170000 != 0100000 {
			continue
		}
		size, err := strconv.ParseUint(parts[6], 10, 64)
		if err != nil || size > maxFile || size > maxTotal-total {
			return nil, fmt.Errorf("directory exceeds extraction limits")
		}
		total += size
		if files[name] {
			return nil, fmt.Errorf("duplicate directory entry")
		}
		files[name] = true
	}
	return files, nil
}
