#!/bin/sh
# Back up or restore the ghidra-mcp storage volume (Ghidra projects, uploaded and
# exported files, the analysis job journal).
#
#   scripts/projects_volume.sh backup  <container> <archive.tar.gz>
#   scripts/projects_volume.sh restore <container> <archive.tar.gz>
#
# backup stops the container first: SIGTERM makes the server save and close every open
# program, so the archive holds consistent Ghidra databases. If the container had to be
# force-killed (exit code 137 / SIGKILL), backup aborts rather than archiving potentially
# corrupted databases. When the container was running beforehand, it is started again on
# exit. restore extracts into a staging directory on the same volume with
# --no-same-owner --no-same-permissions, swaps atomically, and only restarts the
# container if the restore succeeded and the container was previously running.
set -eu

usage() {
	echo "usage: $0 backup|restore <container> <archive.tar.gz>" >&2
	exit 2
}
[ $# -eq 3 ] || usage
action=$1
container=$2
archive=$3
mount=/data/projects

image=$(docker inspect -f '{{.Config.Image}}' "$container")
volume=$(docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$mount\"}}{{.Name}}{{end}}{{end}}" "$container")
[ -n "$volume" ] || { echo "$container has no named volume at $mount" >&2; exit 1; }
was_running=$(docker inspect -f '{{.State.Running}}' "$container")
dir=$(cd "$(dirname "$archive")" && pwd)
name=$(basename "$archive")

case $action in
backup)
	[ ! -e "$archive" ] || { echo "$archive already exists" >&2; exit 1; }
	if [ "$was_running" = "true" ]; then
		docker stop -t 120 "$container" >/dev/null
		trap 'docker start "$container" >/dev/null' EXIT
	fi
	stop_code=$(docker inspect -f '{{.State.ExitCode}}' "$container")
	if [ "$stop_code" = "137" ]; then
		echo "$container exited with code 137 (SIGKILL); refusing to back up potentially inconsistent Ghidra databases" >&2
		exit 1
	fi
	docker run --rm --user 0 --entrypoint sh -v "$volume:$mount:ro" -v "$dir:/backup" "$image" \
		-c 'tar -C "$1" -czf "/backup/$2" . && chown "$3" "/backup/$2"' \
		sh "$mount" "$name" "$(id -u):$(id -g)"
	echo "backed up volume $volume to $archive ($(du -h "$archive" | cut -f1))"
	;;
restore)
	[ -f "$archive" ] || { echo "$archive not found" >&2; exit 1; }
	if [ "$was_running" = "true" ]; then
		docker stop -t 120 "$container" >/dev/null
	fi
	docker run --rm --user 0 --entrypoint sh -v "$volume:$mount" -v "$dir:/backup:ro" "$image" \
		-c '
			set -eu
			mnt=$1
			arc="/backup/$2"
			staging="$mnt/.restore_staging_$$"
			old="$mnt/.restore_backup_$$"
			rm -rf "$staging" "$old"
			mkdir -p "$staging" "$old"
			if ! (tar -tzf "$arc" >/dev/null && tar -C "$staging" -xzf "$arc" --no-same-owner --no-same-permissions); then
				rm -rf "$staging" "$old"
				exit 1
			fi
			chmod -R u-s,g-s "$staging" 2>/dev/null || true
			if [ "$(id -u)" -eq 0 ] && id -u ghidra-mcp >/dev/null 2>&1; then
				chown -R ghidra-mcp:ghidra-mcp "$staging"
			fi
			rollback() {
				for item in "$mnt"/* "$mnt"/.[!.]* "$mnt"/..?*; do
					[ -e "$item" ] || [ -L "$item" ] || continue
					[ "$item" = "$staging" ] || [ "$item" = "$old" ] && continue
					rm -rf "$item"
				done
				for prev in "$old"/* "$old"/.[!.]* "$old"/..?*; do
					[ -e "$prev" ] || [ -L "$prev" ] || continue
					mv "$prev" "$mnt"/
				done
				rm -rf "$staging" "$old"
			}
			for item in "$mnt"/* "$mnt"/.[!.]* "$mnt"/..?*; do
				[ -e "$item" ] || [ -L "$item" ] || continue
				[ "$item" = "$staging" ] || [ "$item" = "$old" ] && continue
				if ! mv "$item" "$old"/; then
					rollback
					exit 1
				fi
			done
			for next in "$staging"/* "$staging"/.[!.]* "$staging"/..?*; do
				[ -e "$next" ] || [ -L "$next" ] || continue
				if ! mv "$next" "$mnt"/; then
					rollback
					exit 1
				fi
			done
			rm -rf "$staging" "$old"
		' \
		sh "$mount" "$name"
	if [ "$was_running" = "true" ]; then
		docker start "$container" >/dev/null
	fi
	echo "restored volume $volume from $archive"
	;;
*)
	usage
	;;
esac
