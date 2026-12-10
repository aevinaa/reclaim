.PHONY: setup demo reset test verify down logs
setup:
	docker compose build
demo:
	docker compose up -d --build
	@echo "PhoenixMesh dashboard: http://localhost:3000"
reset:
	docker compose down -v --remove-orphans
	docker compose up -d --build
test:
	go test ./...
	go vet ./...
	cd dashboard && npm ci && npm run lint && npm run build
verify:
	go test -race ./...
down:
	docker compose down
logs:
	docker compose logs -f --tail=100
