# Demonstration of exact NGINX leaky-bucket algorithm matching CyberGuard's limit_req
# Configuration: zone=cg_shop_login:2m rate=10r/m burst=3 nodelay

class LeakyBucket:
    def __init__(self, rate_per_min, burst):
        self.rate = rate_per_min / 60.0  # requests per second (0.1667 req/s)
        self.burst = burst
        self.tokens = burst + 1.0  # initial capacity (burst + 1)
        self.last = 0.0

    def allow(self, now):
        elapsed = max(0.0, now - self.last) if self.last > 0 else 0.0
        self.last = now
        self.tokens = min(self.burst + 1.0, self.tokens + elapsed * self.rate)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return 200, "HTTP/1.1 200 OK", "Allowed through to origin (Sign-in form HTML)"
        else:
            return 429, "HTTP/1.1 429 Too Many Requests (Retry-After: 60)", "Too many requests. Please slow down."

bucket = LeakyBucket(rate_per_min=10, burst=3)
print("Simulating 15 rapid POST /login requests to ShopEasy (shop.localhost:8000/login):")
print(f"Policy: Rate = 10 req/min, Burst = 3, Algorithm = NGINX leaky bucket (nodelay)\n")
print(f"{'REQUEST':<10} {'OFFSET':<10} {'STATUS CODE':<32} {'FIREWALL ACTION':<25} {'RESPONSE OUTPUT'}")
print("=" * 115)

t = 0.0
for i in range(1, 16):
    status, status_line, body = bucket.allow(t)
    action = "PASSED (Origin Contacted)" if status == 200 else "DROPPED BY PROXY"
    print(f"Req #{i:<5} +{t:>5.2f}s    {status_line:<32} {action:<25} {body}")
    t += 0.05  # rapid automated script: 50 milliseconds between attempts

print("\n" + "=" * 115)
print("Summary: 4 requests allowed (1 base rate token + 3 burst tokens), 11 requests blocked with HTTP 429.")
