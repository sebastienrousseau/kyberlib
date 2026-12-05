# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:04d8f7402b077287a508306c1c16a2eddef2bcf99f12b6bb0cf7b3e00d904b23
COPY . $SRC/kyberlib
WORKDIR $SRC/kyberlib
COPY .clusterfuzzlite/build.sh $SRC/
