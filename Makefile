.PHONY: build run test vet css install dev watch watch-css watch-go clean

# Build binary dengan dashboard ter-embed (pastikan CSS sudah dibuild)
build:
	go build -o mirwaf ./cmd/mirwaf

run:
	go run ./cmd/mirwaf

test:
	go test ./...

vet:
	go vet ./...

install:
	npm install

css:
	npm run build:css

# Mode pengembangan: Tailwind watch (CSS/JS/HTML berubah -> CSS dibuild ulang)
dev: watch-css

watch-css:
	npm run watch:css

# Server Go auto-reload (butuh air: go install github.com/air-verse/air@latest)
watch-go:
	WAF_DEV_STATIC=true air

# Jalankan Tailwind watch + air sekaligus; Ctrl+C menghentikan keduanya
watch:
	@command -v air >/dev/null 2>&1 || { echo "air belum terpasang: go install github.com/air-verse/air@latest"; exit 1; }
	@WAF_DEV_STATIC=true air & AIR_PID=$$!; npm run watch:css & CSS_PID=$$!; trap 'kill $$AIR_PID $$CSS_PID 2>/dev/null' INT TERM EXIT; wait $$AIR_PID $$CSS_PID

clean:
	rm -f mirwaf
	rm -rf tmp
