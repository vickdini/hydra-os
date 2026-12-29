TARGET := x86_64-unknown-uefi
EFI_BIN := target/$(TARGET)/release/hydra.efi
DIST_DIR := dist/x86_64
IMG := $(DIST_DIR)/hydra.img
STORAGE_IMG := $(DIST_DIR)/storage.img
ISO := $(DIST_DIR)/kernel.iso
# wave15 GB begin: the boot image's size (MiB): what goes on it (kernel, README, esp/bin) plus
# 1/16 for the file system plus BOOTIMG_HEADROOM_MB, and never under BOOTIMG_MIN_MB. 40 MiB
# fixed was full at 31 MB of esp/bin (wave 15). Override: make build BOOTIMG_MIN_MB=256
BOOTIMG_MIN_MB ?= 128
BOOTIMG_HEADROOM_MB ?= 32
# wave15 GB end

.PHONY: all build clean rootfs-media userland

all: build

# Linux userland pieces installed into the Ubuntu root by `linux chroot` (needs libdbus-1-dev)
LOGIND := esp/bin/hydra-logind.elf
SOCKACT := esp/bin/hydra-socket-activate.elf
ACCHECK := esp/bin/hydra-access-check.elf
# wave13 GSA: the systemd user-manager stand-in (session bus)
SYSUSER := esp/bin/hydra-systemd-user.elf
# w19-b: udev's control socket (/run/udev/control: udevadm control, udevadm settle)
UDEVCTL := esp/bin/hydra-udev-control.elf
# w23-n: the NetworkManager stand-in (plasma-nm, nmcli; docs/wifi-plan.md 13)
NMSTANDIN := esp/bin/hydra-nm.elf
# w28-v: the VPN modes' egress policy tool (docs/vpn.md)
VPNCTL := esp/bin/hydra-vpnctl.elf
userland: $(LOGIND) $(SOCKACT) $(ACCHECK) $(SYSUSER) $(UDEVCTL) $(NMSTANDIN) $(VPNCTL)

$(LOGIND): userland/hydra-logind/hydra-logind.c
	mkdir -p esp/bin
	gcc -O2 -Wall -o $@ $< -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
	strip $@

$(SYSUSER): userland/hydra-logind/hydra-systemd-user.c userland/hydra-logind/sdunit.h userland/hydra-logind/sdsystem.h
	mkdir -p esp/bin
	gcc -O2 -Wall -Wno-format-truncation -o $@ $< -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
	strip $@

$(NMSTANDIN): userland/hydra-nm/hydra-nm.c userland/hydra-nm/nmcore.h userland/hydra-nm/nmvpn.h
	mkdir -p esp/bin
	gcc -O2 -Wall -Wno-format-truncation -o $@ $< -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
	strip $@

$(VPNCTL): userland/hydra-vpn/hydra-vpnctl.c
	mkdir -p esp/bin
	gcc -O2 -Wall -o $@ $<
	strip $@

$(SOCKACT): userland/hydra-logind/hydra-socket-activate.c
	mkdir -p esp/bin
	gcc -O2 -Wall -o $@ $<
	strip $@

$(ACCHECK): userland/hydra-access/hydra-access-check.c
	mkdir -p esp/bin
	gcc -O2 -Wall -o $@ $<
	strip $@

$(UDEVCTL): userland/hydra-udev/hydra-udev-control.c
	mkdir -p esp/bin
	gcc -O2 -Wall -o $@ $<
	strip $@

$(EFI_BIN):
	@echo "EFI binary must be pre-built via Windows cargo"

build: $(EFI_BIN) $(LOGIND) $(SOCKACT) $(ACCHECK) $(SYSUSER) $(UDEVCTL) $(NMSTANDIN) $(VPNCTL)
	mkdir -p $(DIST_DIR)
	@if [ ! -f $(STORAGE_IMG) ]; then \
		echo "Creating persistent 32MB ATA storage image..."; \
		dd if=/dev/zero of=$(STORAGE_IMG) bs=1M count=32; \
	fi
	cp $(EFI_BIN) $(DIST_DIR)/bootx64.efi
	# wave15 GB begin: the FAT EFI boot image (the ISO's El Torito image), sized from its
	# contents (see BOOTIMG_MIN_MB). El Torito's 16-bit load size cannot name an image over
	# 32 MiB: xorriso writes 0 there (as for the 40 MiB image before), and UEFI firmware (OVMF)
	# then reads the image up to the end of the CD; the FAT inside says its own size. (The ISO
	# has no GPT: -isohybrid-gpt-basdat does nothing without an isohybrid MBR.)
	@[ -f esp/readme.txt ] || { echo "ERROR: esp/readme.txt is missing (copy it from another tree's esp/)"; exit 1; }
	@need=$$(du -cm --apparent-size $(DIST_DIR)/bootx64.efi esp/readme.txt esp/bin | tail -1 | cut -f1); \
	mb=$$((need + need / 16 + $(BOOTIMG_HEADROOM_MB))); \
	[ $$mb -ge $(BOOTIMG_MIN_MB) ] || mb=$(BOOTIMG_MIN_MB); \
	echo "boot image: $$mb MiB for $$need MiB of files"; \
	rm -f $(IMG); \
	dd if=/dev/zero of=$(IMG) bs=1M count=$$mb status=none && mkfs.vfat $(IMG) >/dev/null
	mmd -i $(IMG) ::/EFI ::/EFI/BOOT ::/bin ::/apps
	@full() { echo "ERROR: the boot image $(IMG) is full ($$1)."; \
		echo "  Make it bigger: make build BOOTIMG_HEADROOM_MB=64 (or BOOTIMG_MIN_MB=256), or move"; \
		echo "  test programs out of esp/bin. See BOOTIMG_MIN_MB in the Makefile."; exit 1; }; \
	mcopy -i $(IMG) $(DIST_DIR)/bootx64.efi ::/EFI/BOOT/BOOTX64.EFI || full "the kernel"; \
	mcopy -i $(IMG) esp/readme.txt ::/README.TXT || full "README.TXT"; \
	python3 tools/bootfiles/files_txt.py esp/bin || exit 1; \
	mcopy -i $(IMG) esp/bin/* ::/bin/ || full "esp/bin"; \
	free=$$(mdir -i $(IMG) :: | sed -n 's/^ *\([0-9 ]*\) bytes free.*/\1/p' | tr -d ' '); \
	echo "boot image: $$(( $${free:-0} >> 20 )) MiB free"
	# wave15 GB end
	# Create bootable UEFI ISO with El Torito EFI boot catalog
	rm -rf $(DIST_DIR)/iso_root
	mkdir -p $(DIST_DIR)/iso_root/EFI/BOOT $(DIST_DIR)/iso_root/bin $(DIST_DIR)/iso_root/apps
	cp $(DIST_DIR)/bootx64.efi $(DIST_DIR)/iso_root/EFI/BOOT/BOOTX64.EFI
	cp esp/readme.txt $(DIST_DIR)/iso_root/README.TXT
	cp -r esp/bin/* $(DIST_DIR)/iso_root/bin/
	cp $(IMG) $(DIST_DIR)/iso_root/efiboot.img
	xorriso -as mkisofs -V "HYDRA" -e efiboot.img -no-emul-boot -isohybrid-gpt-basdat -o $(ISO) $(DIST_DIR)/iso_root
	rm -rf $(DIST_DIR)/iso_root

# Installation media: a FAT32 disk holding root filesystem archives from esp/rootfs.
# Attach it as a second disk; `linux rootfs install` finds \rootfs\ubuntu-base.tar.gz on it.
rootfs-media:
	mkdir -p $(DIST_DIR)
	dd if=/dev/zero of=$(DIST_DIR)/rootfs-media.img bs=1M count=256
	mkfs.vfat -F 32 -n HYDRAINST $(DIST_DIR)/rootfs-media.img
	mmd -i $(DIST_DIR)/rootfs-media.img ::/rootfs
	mcopy -i $(DIST_DIR)/rootfs-media.img esp/rootfs/* ::/rootfs/

clean:
	cargo clean
	rm -rf $(DIST_DIR)

docs-pdf:
	python3 scripts/generate_docs_pdf.py || python scripts/generate_docs_pdf.py

