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
			for prev_old in "$mnt"/.restore_old* "$mnt"/.restore_staging* "$mnt"/.restore_state*; do
				if [ -e "$prev_old" ] || [ -L "$prev_old" ]; then
					echo "restore refused: found preserved rollback directory $prev_old from a previous failed restore; resolve manually before retrying" >&2
					exit 1
				fi
			done
			staging=""
			old=""
			state=""
			cleanup_empty_dirs() {
				[ -n "$staging" ] && rm -rf "$staging"
				[ -n "$old" ] && rm -rf "$old"
				[ -n "$state" ] && rm -rf "$state"
			}
			if ! staging=$(mktemp -d "$mnt/.restore_staging_XXXXXX") || \
				! old=$(mktemp -d "$mnt/.restore_old_XXXXXX") || \
				! state=$(mktemp -d "$mnt/.restore_state_XXXXXX"); then
				cleanup_empty_dirs
				echo "restore error: failed to allocate temporary restore directories in $mnt" >&2
				exit 1
			fi
			moved_manifest="$state/phase1_moved.list"
			installed_manifest="$state/phase2_installed.list"
			installed_dir="$state/installed"
			if ! mkdir -p "$installed_dir" || ! : > "$moved_manifest" || ! : > "$installed_manifest"; then
				cleanup_empty_dirs
				echo "restore error: failed to initialize restore state manifests" >&2
				exit 1
			fi
			if ! (tar -tzf "$arc" >/dev/null && tar -C "$staging" -xzf "$arc" --no-same-owner --no-same-permissions); then
				cleanup_empty_dirs
				exit 1
			fi
			chmod -R u-s,g-s "$staging" 2>/dev/null || true
			if [ "$(id -u)" -eq 0 ] && id -u ghidra-mcp >/dev/null 2>&1; then
				chown -R ghidra-mcp:ghidra-mcp "$staging"
			fi
			rollback() {
				rb_phase=$1
				rb_err=0
				if [ "$rb_phase" = "phase2" ] && [ -d "$installed_dir" ]; then
					for marker in "$installed_dir"/* "$installed_dir"/.[!.]* "$installed_dir"/..?*; do
						[ -e "$marker" ] || [ -L "$marker" ] || continue
						installed_name=${marker##*/}
						target="$mnt/$installed_name"
						if [ -e "$target" ] || [ -L "$target" ]; then
							if ! rm -rf "$target"; then
								echo "rollback error: failed to remove newly installed item $target" >&2
								rb_err=1
							fi
						fi
					done
				fi
				for src in "$old"/* "$old"/.[!.]* "$old"/..?*; do
					[ -e "$src" ] || [ -L "$src" ] || continue
					moved_name=${src##*/}
					dst="$mnt/$moved_name"
					if [ -e "$dst" ] || [ -L "$dst" ]; then
						echo "rollback error: destination $dst already exists; keeping backup at $src" >&2
						rb_err=1
					elif ! mv "$src" "$dst"; then
						echo "rollback error: failed to restore $src to $dst" >&2
						rb_err=1
					fi
				done
				for leftover in "$old"/* "$old"/.[!.]* "$old"/..?*; do
					if [ -e "$leftover" ] || [ -L "$leftover" ]; then
						echo "rollback error: backup directory still contains unrestored item $leftover" >&2
						rb_err=1
					fi
				done
				if [ "$rb_err" -eq 0 ]; then
					rm -rf "$staging" "$old" "$state"
				else
					echo "rollback incomplete: preserving backup=$old staging=$staging manifests=$state for manual recovery" >&2
				fi
			}
			cutover_phase=""
			trap '\''if [ "$cutover_phase" = "phase1" ] || [ "$cutover_phase" = "phase2" ]; then cutover_phase="rolling_back"; rollback "$cutover_phase_active"; fi'\'' EXIT
			# Phase 1: record each item in NUL-delimited manifest BEFORE moving into $old.
			cutover_phase_active="phase1"
			cutover_phase="phase1"
			for item in "$mnt"/* "$mnt"/.[!.]* "$mnt"/..?*; do
				[ -e "$item" ] || [ -L "$item" ] || continue
				[ "$item" = "$staging" ] || [ "$item" = "$old" ] || [ "$item" = "$state" ] && continue
				base=${item##*/}
				case $base in
				.restore_staging*|.restore_old*|.restore_state*)
					echo "restore refused: found preserved rollback directory $item from a previous failed restore; resolve manually before retrying" >&2
					cutover_phase="rolling_back"
					rollback phase1
					exit 1
					;;
				esac
				if ! printf "%s\0" "$base" >> "$moved_manifest"; then
					echo "restore error: phase 1 manifest write failed before moving $base" >&2
					cutover_phase="rolling_back"
					rollback phase1
					exit 1
				fi
				if ! mv "$item" "$old/$base"; then
					echo "restore error: phase 1 backup failed while moving $base" >&2
					cutover_phase="rolling_back"
					rollback phase1
					exit 1
				fi
			done
			# Phase 2: record each staged item BEFORE installing into $mnt.
			cutover_phase_active="phase2"
			cutover_phase="phase2"
			for next in "$staging"/* "$staging"/.[!.]* "$staging"/..?*; do
				[ -e "$next" ] || [ -L "$next" ] || continue
				base=${next##*/}
				case $base in
				.restore_staging*|.restore_old*|.restore_state*)
					echo "restore error: archive contains reserved restore path $base" >&2
					cutover_phase="rolling_back"
					rollback phase2
					exit 1
					;;
				esac
				if [ "$mnt/$base" = "$staging" ] || [ "$mnt/$base" = "$old" ] || [ "$mnt/$base" = "$state" ]; then
					echo "restore error: archive contains reserved restore path $base" >&2
					cutover_phase="rolling_back"
					rollback phase2
					exit 1
				fi
				if ! : > "$installed_dir/$base" || ! printf "%s\0" "$base" >> "$installed_manifest"; then
					echo "restore error: phase 2 manifest write failed before installing $base" >&2
					cutover_phase="rolling_back"
					rollback phase2
					exit 1
				fi
				if ! mv "$next" "$mnt/$base"; then
					echo "restore error: phase 2 install failed while moving $base" >&2
					cutover_phase="rolling_back"
					rollback phase2
					exit 1
				fi
			done
			cutover_phase="done"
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
