#!/bin/sh
# Back up or restore the ghidra-mcp storage volume (Ghidra projects, uploaded and
# exported files, the analysis job journal).
#
#   scripts/projects_volume.sh backup  <container> <archive.tar.gz>
#   scripts/projects_volume.sh restore <container> <archive.tar.gz>
#
# backup stops the container first: SIGTERM makes the server save and close every open
# program, so the archive holds consistent Ghidra databases. The container is started
# again afterwards, also when the backup fails. restore needs the container to exist
# (it supplies the image and the volume mounted at /data/projects), replaces the
# volume's contents with the archive (after checking the archive reads), and starts the
# container.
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
dir=$(cd "$(dirname "$archive")" && pwd)
name=$(basename "$archive")

case $action in
backup)
	[ ! -e "$archive" ] || { echo "$archive already exists" >&2; exit 1; }
	docker stop -t 120 "$container" >/dev/null
	trap 'docker start "$container" >/dev/null' EXIT
	docker run --rm --user 0 --entrypoint sh -v "$volume:$mount:ro" -v "$dir:/backup" "$image" \
		-c 'tar -C "$1" -czf "/backup/$2" . && chown "$3" "/backup/$2"' \
		sh "$mount" "$name" "$(id -u):$(id -g)"
	echo "backed up volume $volume to $archive ($(du -h "$archive" | cut -f1))"
	;;
restore)
	[ -f "$archive" ] || { echo "$archive not found" >&2; exit 1; }
	docker stop -t 120 "$container" >/dev/null
	trap 'docker start "$container" >/dev/null' EXIT
	docker run --rm --user 0 --entrypoint sh -v "$volume:$mount" -v "$dir:/backup:ro" "$image" \
		-c 'tar -tzf "/backup/$2" >/dev/null && find "$1" -mindepth 1 -delete && tar -C "$1" -xzpf "/backup/$2" --same-owner' \
		sh "$mount" "$name"
	echo "restored volume $volume from $archive"
	;;
*)
	usage
	;;
esac
