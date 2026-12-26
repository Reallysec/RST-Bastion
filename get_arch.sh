# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

ARCH="$(arch)"
case "$ARCH" in
'x86_64')
	export ARCH='amd64'
	echo $ARCH
	;;
'aarch64')
	export ARCH='arm64'
	echo $ARCH
	;;
*)
	export ARCH=$ARCH
	echo $ARCH
	;;
esac
