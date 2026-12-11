# Scanner image for https://github.com/Consensys-Incorporated/gnark
# Note: pinned solc static binary below is linux-amd64, so the platform is pinned too:
# a non-amd64 builder fails here at FROM rather than later at sha256sum/exec.
FROM --platform=linux/amd64 golang:1.27-bookworm

# GOTOOLCHAIN=local forbids toolchain downloads (the scan runs offline), so the image's Go must satisfy
# go.mod's `go` directive. The floating 1.27-bookworm tag tracks the latest 1.27.x; once go.mod requires
# 1.28 or newer, the build breaks until this tag is bumped.
ENV DEBIAN_FRONTEND=noninteractive \
    GOTOOLCHAIN=local

# Install pinned solc static binary for Solidity verifier checks (-tags=release_checks,solccheck).
ARG SOLC_BIN=solc-linux-amd64-v0.8.39+commit.ce47f2c8
ARG SOLC_SHA256=b8b0642d46838575d3177628b685564b52f51f2aee546cb4dce781951d23c666
RUN curl -fsSL "https://binaries.soliditylang.org/linux-amd64/${SOLC_BIN}" -o /usr/local/bin/solc \
    && echo "${SOLC_SHA256}  /usr/local/bin/solc" | sha256sum -c - \
    && chmod +x /usr/local/bin/solc \
    && solc --version

# Scanner contract: the repository checkout lives at /src.
COPY . /src
WORKDIR /src

# Download all Go modules and compile pinned Go tools while network access is available.
RUN go mod download && go mod verify \
    && go tool goimports -l ./frontend >/dev/null \
    && go build -o /dev/null github.com/klauspost/asmfmt/cmd/asmfmt

# Pre-warm go-ethereum (abigen + simulated EVM backend) used by test/solcheck while online.
RUN go test -p 1 -parallel 1 -tags=release_checks,solccheck \
      -run '^TestNoCommitment/Groth16/bn254$' ./backend/solidity

# Warm Go build cache across standard, solccheck, and race builds.
RUN go build ./... \
    && go test -short -run '^$' ./frontend/... ./constraint/... ./backend/... ./gkr/... ./std/... ./test/... \
    && go test -tags=release_checks,solccheck -run '^$' ./backend/solidity/... \
    && go test -race -short -run '^$' ./frontend/... ./constraint/... ./backend/groth16 ./backend/plonk

# The scan runs offline. Serve Go module lookups (including test/solcheck's go-ethereum) from the local cache.
ENV GOPROXY=file:///go/pkg/mod/cache/download \
    GOSUMDB=off

# Required offline verification: package tests + uncached Solidity verifier checks (Groth16 & PLONK, BN254 & BLS12-381).
RUN go test -count=1 -short ./frontend/... ./constraint/... \
    && go test -count=1 -p 1 -parallel 1 -tags=release_checks,solccheck \
      -run '^TestNoCommitment/(Groth16|PLONK)/(bn254|bls12_381)$' ./backend/solidity

CMD ["bash"]
