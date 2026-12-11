all:
	docker build --platform linux/amd64 -t revng:0.1 .

demo: all
	$(CC) -o demo demo.c
	docker run --rm --platform linux/amd64 -i revng:0.1 < demo

shell: all
	docker run --rm --platform linux/amd64 -it --entrypoint /bin/bash revng:0.1

.PHONY: all demo shell
