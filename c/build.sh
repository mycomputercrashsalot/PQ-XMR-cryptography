#!/usr/bin/env bash
# builds the pq library of the c/ tree into build/libmonero_c_pq.so
#
# usage: ./build.sh <liboqs-include-dir> <liboqs-lib-dir>
#   the two arguments name a liboqs 0.16.0 build with the HQC family enabled
#   (see the workflow in .github/workflows/tests.yml for the pinned tarball
#   and its digest, and the vendor README of the monero-c fork for the recipe)
#
# the two-step pattern is deliberate: the pqclean sources compile as C, the pq
# surface compiles as C++, and the link runs under the C++ driver so the C++
# runtime joins the shared library
set -euo pipefail

OQS_INCLUDE="${1:?usage: ./build.sh <liboqs-include-dir> <liboqs-lib-dir>}"
OQS_LIB="${2:?usage: ./build.sh <liboqs-include-dir> <liboqs-lib-dir>}"
cd "$(dirname "$0")"

# the openssl location: pkg-config names it where the platform hides it (the homebrew
# prefix on macOS); on the linux runners the default path answers and pkg-config agrees
OPENSSL_CFLAGS="$(pkg-config --cflags openssl 2>/dev/null || true)"
OPENSSL_LIBS="$(pkg-config --libs openssl 2>/dev/null || echo -lcrypto)"

C_SOURCES="
  pqclean/ml-kem-768/cbd.c pqclean/ml-kem-768/indcpa.c pqclean/ml-kem-768/kem.c
  pqclean/ml-kem-768/ntt.c pqclean/ml-kem-768/poly.c pqclean/ml-kem-768/polyvec.c
  pqclean/ml-kem-768/reduce.c pqclean/ml-kem-768/symmetric-shake.c pqclean/ml-kem-768/verify.c
  pqclean/common/fips202.c pqclean/common/randombytes.c
  pqclean/ml-dsa-65/ntt.c pqclean/ml-dsa-65/packing.c pqclean/ml-dsa-65/poly.c
  pqclean/ml-dsa-65/polyvec.c pqclean/ml-dsa-65/reduce.c pqclean/ml-dsa-65/rounding.c
  pqclean/ml-dsa-65/sign.c pqclean/ml-dsa-65/symmetric-shake.c
  pqclean/ml-kem-1024/cbd.c pqclean/ml-kem-1024/indcpa.c pqclean/ml-kem-1024/kem.c
  pqclean/ml-kem-1024/ntt.c pqclean/ml-kem-1024/poly.c pqclean/ml-kem-1024/polyvec.c
  pqclean/ml-kem-1024/reduce.c pqclean/ml-kem-1024/symmetric-shake.c pqclean/ml-kem-1024/verify.c
"

mkdir -p build/obj
for src in $C_SOURCES; do
  obj="build/obj/$(echo "$src" | tr '/' '_').o"
  cc -c -fPIC -O2 -I pqclean/ml-kem-768 -I pqclean/common -I pqclean/ml-dsa-65 -I pqclean/ml-kem-1024 "$src" -o "$obj"
done

c++ -c -fPIC -O2 -std=c++14 \
  -I . -I src \
  -I pqclean/ml-kem-768 -I pqclean/common -I pqclean/ml-dsa-65 -I pqclean/ml-kem-1024 \
  -I "$OQS_INCLUDE" $OPENSSL_CFLAGS \
  src/utils/monero_c_pq.cpp -o build/obj/monero_c_pq.o

c++ -shared -o build/libmonero_c_pq.so build/obj/*.o "$OQS_LIB/liboqs.a" $OPENSSL_LIBS
echo "built build/libmonero_c_pq.so"
