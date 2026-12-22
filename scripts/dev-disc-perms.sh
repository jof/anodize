#!/bin/sh
# Make the BD-R images in the dev VM's 9p share readable on its next boot.
#
# QEMU shares the folder with security_model=mapped-xattr, which keeps the
# guest's owner and mode of each file in user.virtfs.* extended attributes.
# cdemu writes its images 0600, and the next boot could not read them. Drop
# those attributes and open the files up; it is a test disc.
#
# Usage: dev-disc-perms.sh DIR
set -eu
dir=${1:?usage: $0 DIR}

for f in "$dir"/*.iso; do
	[ -f "$f" ] || continue
	if command -v xattr >/dev/null 2>&1; then
		# macOS
		xattr -c "$f"
	elif command -v setfattr >/dev/null 2>&1; then
		getfattr --absolute-names -m '^user\.virtfs\.' "$f" 2>/dev/null |
			grep '^user\.virtfs\.' |
			while read -r name; do setfattr -x "$name" "$f"; done
	elif command -v python3 >/dev/null 2>&1; then
		python3 -I -c '
import os, sys
for name in os.listxattr(sys.argv[1]):
    if name.startswith("user.virtfs."):
        os.removexattr(sys.argv[1], name)
' "$f"
	else
		echo "$0: need xattr, setfattr or python3 to fix $f" >&2
		exit 1
	fi
	chmod 666 "$f"
done
