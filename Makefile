.DEFAULT_GOAL := docker-build

DOCKER ?= docker
DOCKER_TARGET ?= with-api
DOCKER_IMAGE ?= rustdesk-server:$(DOCKER_TARGET)
DOCKER_BUILD_ARGS ?=

.PHONY: docker-build
docker-build:
	$(DOCKER) build -f docker/Dockerfile.source \
		--target "$(DOCKER_TARGET)" \
		-t "$(DOCKER_IMAGE)" $(DOCKER_BUILD_ARGS) .
