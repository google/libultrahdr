#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  printf 'Usage: %s new-work-directory\n' "$0" >&2
  exit 1
fi

case "$1" in
  /*) work=$1 ;;
  *) work=$PWD/$1 ;;
esac

# mkdir also refuses existing symlinks and directories.
if ! mkdir "$work"; then
  printf 'Could not create a new work directory: %s\n' "$work" >&2
  exit 1
fi

revision=1631ae2046975537676a2e701829f3c04c87beb1
source_dir=$work/source
prefix=$work/prefix
git init "$source_dir"
git -C "$source_dir" remote add origin https://github.com/libjxl/libjxl.git
git -C "$source_dir" fetch --depth=1 origin "$revision"
fetched=$(git -C "$source_dir" rev-parse FETCH_HEAD)
if [ "$fetched" != "$revision" ]; then
  printf 'Unexpected fetched revision: %s\n' "$fetched" >&2
  exit 1
fi
git -C "$source_dir" checkout --detach "$revision"

cmake -S "$source_dir" -B "$work/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_RPATH="$prefix/lib" -DBUILD_TESTING=OFF \
  -DJPEGXL_ENABLE_TOOLS=OFF -DJPEGXL_ENABLE_EXAMPLES=OFF \
  -DJPEGXL_ENABLE_BENCHMARK=OFF -DJPEGXL_ENABLE_JNI=OFF \
  -DJPEGXL_ENABLE_SKCMS=OFF -DJPEGXL_ENABLE_SJPEG=OFF \
  -DJPEGXL_ENABLE_DOXYGEN=OFF -DJPEGXL_ENABLE_MANPAGES=OFF \
  -DJPEGXL_ENABLE_OPENEXR=OFF -DJPEGXL_ENABLE_TCMALLOC=OFF \
  -DPROVISION_DEPENDENCIES=OFF
cmake --build "$work/build" --parallel 4
cmake --install "$work/build"
printf 'Installed libjxl and libjxl_threads in %s\n' "$prefix"
printf 'Set PKG_CONFIG_PATH to %s/lib/pkgconfig\n' "$prefix"
