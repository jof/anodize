# Dev ISO module — cdemu virtual optical drive + SSH + networking.
#
# Included by the dev ISO configurations in flake.nix (both amd64 and arm64).
# Provides a virtual BD-R via cdemu SCSI generic passthrough so the real
# SG_IO MMC disc write code path is exercised end-to-end without hardware.
# Also enables SSH (key-based), DHCP networking, and a debug user.

{ config, lib, pkgs, cdemu-src, ... }:
let
  # Build cdemu from the custom fork (multi-session recording fixes), daemon
  # and libmirage both: libmirage turns the images into a disc, so it decides
  # which sessions a loaded disc has and where they are. Reuses the nixpkgs
  # derivations, only replacing the source trees.
  libmirage = pkgs.libmirage.overrideAttrs (old: {
    version = "3.3.1-anodize";
    src = "${cdemu-src}/libmirage";
  });
  cdemu-daemon = (pkgs.cdemu-daemon.override { inherit libmirage; }).overrideAttrs (old: {
    version = "3.3.1-anodize";
    src = "${cdemu-src}/cdemu-daemon";
  });
in
{
  systemd.tmpfiles.rules = [
    "d /run/anodize/share 0775 root wheel -"      # 9p mount point for dev-disc
  ];

  # Virtual SCSI HBA kernel module.
  # Creates /dev/sr0 (block) and /dev/sg0 (SCSI generic) for cdemu virtual drives.
  boot.kernelModules       = [ "vhba" "sg" ];
  boot.extraModulePackages = [ config.boot.kernelPackages.vhba ];

  # vhba_ctl: allow the ceremony user (group "wheel") to communicate with the
  # vhba kernel module.  cdemu-daemon runs as the ceremony user and opens
  # /dev/vhba_ctl to register the virtual SCSI host adapter.
  services.udev.extraRules = ''
    SUBSYSTEM=="misc", KERNEL=="vhba_ctl", MODE="0660", GROUP="wheel"
    SUBSYSTEM=="scsi_generic", MODE="0660", GROUP="wheel"
  '';

  # ── Networking (dev ISOs) ──────────────────────────────────────────────────
  networking.useDHCP = lib.mkForce true;

  # ── SSH (dev ISOs) ─────────────────────────────────────────────────────────
  services.openssh = {
    enable = lib.mkForce true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
    };
  };

  # ceremony: authenticated for interactive ceremony sessions.
  users.users.ceremony.openssh.authorizedKeys.keyFiles = [
    ../scripts/dev-ssh-key.pub
  ];

  # debug: bash login shell for non-interactive diagnosis via SSH.
  # Same dev key; wheel group grants access to /dev/sr*, /dev/vhba_ctl, etc.
  users.users.debug = {
    isNormalUser = true;
    extraGroups  = [ "wheel" ];
    password     = "";
    shell        = pkgs.bash;
    openssh.authorizedKeys.keyFiles = [ ../scripts/dev-ssh-key.pub ];
  };

  # ── Dev packages ────────────────────────────────────────────────────────────

  environment.systemPackages = [
    pkgs.sg3_utils              # SCSI diagnostic tools
    pkgs.softhsm                # SoftHSM2 PKCS#11 module (dev/testing)
    pkgs.opensc                 # PKCS#11 utilities (pkcs11-tool, etc.)
    pkgs.iproute2               # ip(8) — network diagnostics

    # Quick network info for remote SSH access.
    (pkgs.writeShellScriptBin "anodize-netinfo" ''
      echo "=== Network Interfaces ==="
      ${pkgs.iproute2}/bin/ip -brief addr show
      echo
      echo "=== SSH Host Keys ==="
      for f in /etc/ssh/ssh_host_*_key.pub; do
        ${pkgs.openssh}/bin/ssh-keygen -lf "$f"
      done
    '')
  ];

  # SoftHSM2 module path — the SoftHsmBackend reads this env var to locate
  # the PKCS#11 library.  The YubiHSM backend uses native USB HID and does
  # not need any PKCS#11 module.
  environment.variables.SOFTHSM2_MODULE = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";

  # cdemu-daemon: userspace optical drive emulator, run as a user service.
  # Started on demand by the sentinel's ensure_cdemu() via
  # `systemctl --user start cdemu-load-bdr` (which pulls in cdemu-daemon
  # via Requires=).  NOT wantedBy default.target to avoid session
  # lifecycle issues when SSH sessions come and go.
  systemd.user.services.cdemu-daemon = {
    description = "CDEmu daemon — virtual optical drive";
    serviceConfig = {
      Type       = "simple";
      ExecStart  = "${cdemu-daemon}/bin/cdemu-daemon --num-devices=1";
      Restart    = "on-failure";
      RestartSec = "1s";
    };
  };

  # Load a blank BD-R image into cdemu slot 0 once the daemon is D-Bus-ready.
  # Pulled in by cdemu-daemon via Wants= or started explicitly by the TUI.
  systemd.user.services.cdemu-load-bdr = {
    description = "Load blank BD-R into cdemu slot 0";
    after       = [ "cdemu-daemon.service" ];
    requires    = [ "cdemu-daemon.service" ];
    serviceConfig = {
      Type            = "oneshot";
      RemainAfterExit = true;
      ExecStart = pkgs.writeShellScript "cdemu-load-bdr" ''
        set -euo pipefail
        share=/run/anodize/share

        # Wait for the share directory to be ready.
        # Under QEMU this is a 9p virtio mount; on bare metal it's a plain
        # tmpfs directory created by tmpfiles.rules.  Either way, we just
        # need it to exist and be writable.
        for i in $(seq 1 30); do
          if [ -d "$share" ] && [ -w "$share" ]; then break; fi
          if [ "$i" -eq 30 ]; then
            echo "ERROR: share dir $share not writable after 30s" >&2
            exit 1
          fi
          sleep 1
        done

        # Wait for cdemu-daemon to register on the session D-Bus (up to 30 s).
        for i in $(seq 1 30); do
          if ${pkgs.glib}/bin/gdbus introspect --session \
               --dest net.sf.cdemu.CDEmuDaemon \
               --object-path /Daemon >/dev/null 2>&1; then
            break
          fi
          if [ "$i" -eq 30 ]; then
            echo "ERROR: cdemu-daemon not on session bus after 30s" >&2
            exit 1
          fi
          sleep 1
        done

        # cdemu's DeviceCreateBlank saves the file as .iso regardless of
        # what path you pass, so always use .iso extension.
        #
        # NOTE: 9p mapped-xattr stores guest permissions in extended
        # attributes.  cdemu creates files that end up owned by the host
        # UID with 0600 mode, making them unreadable on the next boot.
        # The Makefile's qemu targets run scripts/dev-disc-perms.sh on the
        # host before each boot to strip them.
        if [ -s "$share/test-bdr.iso" ]; then
          # Build file list: base image + any additional session files
          # cdemu's ISO writer creates test-bdr-SS-TT.iso for session SS track TT
          files="'$share/test-bdr.iso'"
          # Sort by the track number. Discs burned before cdemu kept the
          # session count across a reload restart their session numbers
          # (test-bdr-02-04.iso is track 4), so the session number does not
          # give the order.
          for f in $(ls "$share"/test-bdr-*.iso 2>/dev/null | sort -t- -k4,4n); do
            files="$files, '$f'"
          done
          echo "Loading existing BD-R image: [$files]"
          ${pkgs.glib}/bin/gdbus call --session \
            --dest net.sf.cdemu.CDEmuDaemon \
            --object-path /Daemon \
            --method net.sf.cdemu.CDEmuDaemon.DeviceLoad \
            0 "[$files]" \
            "{'writer-id': <'WRITER-ISO'>, 'medium-type': <'bdr'>}"
        else
          echo "Creating new blank BD-R image at $share/test-bdr.iso"
          ${pkgs.glib}/bin/gdbus call --session \
            --dest net.sf.cdemu.CDEmuDaemon \
            --object-path /Daemon \
            --method net.sf.cdemu.CDEmuDaemon.DeviceCreateBlank \
            0 "$share/test-bdr.iso" \
            "{'writer-id': <'WRITER-ISO'>, 'medium-type': <'bdr'>}"
        fi
      '';
    };
  };

  # Mount point for the virtio-9p host share (dev-disc/ in the repo).
  # On bare metal the 9p device doesn't exist; nofail + short timeout let
  # boot proceed — the tmpfiles rule above already created the directory.
  fileSystems."/run/anodize/share" = {
    device  = "dev-disc";
    fsType  = "9p";
    options = [ "trans=virtio" "version=9p2000.L" "msize=104857600" "nofail" "x-systemd.device-timeout=5s" "access=any" ];
  };
}
