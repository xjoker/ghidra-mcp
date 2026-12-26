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
# --no-same-owner --no-same-permissions, performs a two-phase manifest-tracked cutover
# (moving existing entries to backup first, then installing staged entries, with
# phase-aware rollback on failure), and only restarts the container if the restore
# succeeded and the container was previously running.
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
			old="$mnt/.restore_old_$$"
			state="$mnt/.restore_state_$$"
			moved_manifest="$state/phase1_moved.list"
			installed_manifest="$state/phase2_installed.list"
			rm -rf "$staging" "$old" "$state"
			mkdir -p "$staging" "$old" "$state"
			: > "$moved_manifest"
			: > "$installed_manifest"
			if ! (tar -tzf "$arc" >/dev/null && tar -C "$staging" -xzf "$arc" --no-same-owner --no-same-permissions); then
				rm -rf "$staging" "$old" "$state"
				exit 1
			fi
			chmod -R u-s,g-s "$staging" 2>/dev/null || true
			if [ "$(id -u)" -eq 0 ] && id -u ghidra-mcp >/dev/null 2>&1; then
				chown -R ghidra-mcp:ghidra-mcp "$staging"
			fi
			rollback() {
				rb_phase=$1
				rb_err=0
				if [ "$rb_phase" = "phase2" ] && [ -f "$installed_manifest" ]; then
					while IFS= read -r installed_name || [ -n "$installed_name" ]; do
						[ -n "$installed_name" ] || continue
						target="$mnt/$installed_name"
						if [ -e "$target" ] || [ -L "$target" ]; then
							if ! rm -rf "$target"; then
								echo "rollback error: failed to remove newly installed item $target" >&2
								rb_err=1
							fi
						fi
					done < "$installed_manifest"
				fi
				if [ -f "$moved_manifest" ]; then
					while IFS= read -r moved_name || [ -n "$moved_name" ]; do
						[ -n "$moved_name" ] || continue
						src="$old/$moved_name"
						dst="$mnt/$moved_name"
						if [ -e "$src" ] || [ -L "$src" ]; then
							if [ -e "$dst" ] || [ -L "$dst" ]; then
								echo "rollback error: destination $dst already exists; keeping backup at $src" >&2
								rb_err=1
							elif ! mv "$src" "$dst"; then
								echo "rollback error: failed to restore $src to $dst" >&2
								rb_err=1
							fi
						fi
					done < "$moved_manifest"
				fi
				if [ "$rb_err" -eq 0 ]; then
					rm -rf "$staging" "$old" "$state"
				else
					echo "rollback incomplete: preserving backup=$old staging=$staging manifests=$state for manual recovery" >&2
				fi
			}
			# Phase 1: move existing volume entries into $old, recording each moved item.
			for item in "$mnt"/* "$mnt"/.[!.]* "$mnt"/..?*; do
				[ -e "$item" ] || [ -L "$item" ] || continue
				[ "$item" = "$staging" ] || [ "$item" = "$old" ] || [ "$item" = "$state" ] && continue
				base=${item##*/}
				if ! mv "$item" "$old/$base"; then
					echo "restore error: phase 1 backup failed while moving $base" >&2
					rollback phase1
					exit 1
				fi
				printf "%s\n" "$base" >> "$moved_manifest"
			done
			# Phase 2: install staged archive entries into $mnt, recording each installed item.
			for next in "$staging"/* "$staging"/.[!.]* "$staging"/..?*; do
				[ -e "$next" ] || [ -L "$next" ] || continue
				base=${next##*/}
				if [ "$mnt/$base" = "$staging" ] || [ "$mnt/$base" = "$old" ] || [ "$mnt/$base" = "$state" ]; then
					echo "restore error: archive contains reserved restore path $base" >&2
					rollback phase2
					exit 1
				fi
				if ! mv "$next" "$mnt/$base"; then
					echo "restore error: phase 2 install failed while moving $base" >&2
					rollback phase2
					exit 1
				fi
				printf "%s\n" "$base" >> "$installed_manifest"
			done
			rm -rf "$staging" "$old" "$state"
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
