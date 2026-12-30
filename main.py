"""Secure Group Multicast: cây khoá LKH nhị phân (N=8), AES-256-GCM, chính sách ABAC.
Key server và client chỉ trao đổi qua TCP; mỗi client chỉ biết khoá mình giải mã được."""
import base64, json, os, socket, threading
from datetime import time as clock
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

N, H = 8, 3
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode

def enc(key, data, aad):
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, data, aad.encode()))

def dec(key, token, aad):
    raw = unb64(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad.encode())

def new_key(): return AESGCM.generate_key(256)

# Cây dạng heap: gốc = 1, lá = 8..15, thành viên i ở lá 7+i
def leaf(i): return N + i - 1
def path(n):
    while n > 1:
        n //= 2
        yield n

def abac_allow(subject, action, now):
    """ALLOW IF Role == 'Publisher' AND Action == 'multicast' AND 08:00 <= Time <= 18:00"""
    return subject.get("role") == "Publisher" and action == "multicast" and clock(8) <= now <= clock(18)

class KeyServer:
    def __init__(self, port=0):
        self.sock = socket.create_server(("127.0.0.1", port))
        self.port = self.sock.getsockname()[1]
        self.conns, self.keys, self.members = {}, {}, set()

    def accept(self, individual_keys):
        c, _ = self.sock.accept()
        f = c.makefile("rw", encoding="utf-8")
        cid = json.loads(f.readline())["hello"]
        self.conns[cid] = f
        self.individual = individual_keys

    def send(self, cid, msg):
        f = self.conns[cid]
        f.write(json.dumps(msg) + "\n"); f.flush()
        f.readline()      # ACK

    def broadcast(self, msg):
        for cid in self.conns:  # KỂ CẢ người ngoài nhóm: coi như kẻ nghe lén
            self.send(cid, msg)

    def has_members(self, node):
        if node >= N: return node - N + 1 in self.members
        return self.has_members(2 * node) or self.has_members(2 * node + 1)

    def block(self, node, under, under_key):
        return {"node": node, "under": under, "data": enc(under_key, self.keys[node], f"{node}|{under}")}

    def join(self, i, quiet=False):
        L = leaf(i)
        old = {p: self.keys[p] for p in path(L) if self.has_members(p)}
        self.members.add(i)
        self.keys[L] = new_key()
        for p in path(L): self.keys[p] = new_key()
        # multicast cho thành viên cũ: khoá mới mã hoá bằng khoá CŨ của cùng nút
        blocks = [self.block(p, p, old[p]) for p in path(L) if p in old]
        self.broadcast({"type": "JOIN", "rekey_node": L, "blocks": blocks})
        # unicast cho người mới: khoá lá (bọc bằng khoá riêng) và khoá trên đường đi
        uni = [{"node": L, "under": 0, "data": enc(self.individual[i], self.keys[L], f"{L}|0")}]
        uni += [self.block(p, L, self.keys[L]) for p in path(L)]
        self.send(i, {"type": "WELCOME", "rekey_node": L, "blocks": uni})
        if not quiet:
            print(f"[CLIENT_{i}] Joining Group... LKH Rekey Sent: {len(blocks)} Encrypted Blocks "
                  f"(+{len(uni)} unicast cho thành viên mới).")

    def leave(self, i):
        L = leaf(i)
        self.members.discard(i); del self.keys[L]
        blocks = []
        for p in path(L):                       # từ dưới lên
            if not self.has_members(p): continue
            self.keys[p] = new_key()
            for child in (2 * p, 2 * p + 1):
                if self.has_members(child):
                    blocks.append(self.block(p, child, self.keys[child]))
        print(f"[CLIENT_{i}] Leaving Group... Executing Forward Secrecy Rekey.")
        print(f"[KEY_SERVER] Generated {len(blocks)} Rekey Blocks (2h-1 = {2*H-1}). Revoked Client_{i}.")
        self.broadcast({"type": "LEAVE", "rekey_node": L, "blocks": blocks})

    def multicast(self, subject, text, now):
        if not abac_allow(subject, "multicast", now):
            print(f"[ABAC_ENGINE] Policy Evaluation DENIED (role={subject.get('role')}, time={now:%H:%M}).")
            return False
        print(f"[ABAC_ENGINE] Policy Evaluation PASSED (role={subject['role']}, time={now:%H:%M}).")
        print("[KEY_SERVER] Multicast Dispatch: AES-256-GCM Payload Encrypted under Root Key.")
        self.broadcast({"type": "DATA", "data": enc(self.keys[1], text.encode(), "DATA")})
        return True

class Client(threading.Thread):
    def __init__(self, i, port, individual):
        super().__init__(daemon=True)
        self.i, self.keys, self.individual = i, {}, individual
        self.inbox, self.recorded = [], []
        self.sock = socket.create_connection(("127.0.0.1", port))
        self.f = self.sock.makefile("rw", encoding="utf-8")
        self.f.write(json.dumps({"hello": i}) + "\n"); self.f.flush()

    def run(self):
        for line in self.f:
            m = json.loads(line)
            if m["type"] == "DATA":
                self.recorded.append(m["data"])
                text = self.open(m["data"])
                if text is not None: self.inbox.append(text)
            else:
                for b in m["blocks"]:
                    k = self.individual if b["under"] == 0 else self.keys.get(b["under"])
                    if k is None: continue
                    try: self.keys[b["node"]] = dec(k, b["data"], f"{b['node']}|{b['under']}")
                    except InvalidTag: pass      # khoá mình giữ không đúng khối này
            self.f.write("ACK\n"); self.f.flush()

    def open(self, token):
        for k in list(self.keys.values()):
            try: return dec(k, token, "DATA").decode()
            except InvalidTag: pass
        return None

def main():
    srv = KeyServer()
    individual = {i: new_key() for i in range(1, N + 1)}   # khoá riêng đăng ký trước
    clients = {}
    for i in individual:
        clients[i] = Client(i, srv.port, individual[i])
        srv.accept(individual); clients[i].start()
    for i in range(1, 8):
        srv.join(i, quiet=True)
    print(f"[KEY_SERVER] LKH Binary Tree Initialized (N={N}, h={H}); 7 thành viên, chỗ số 8 còn trống.")
    pub, sub = {"role": "Publisher"}, {"role": "Subscriber"}
    def got(text): return sorted(i for i, c in clients.items() if text in c.inbox)

    assert srv.multicast(pub, "M1 truoc khi client 8 vao", clock(9, 0))
    assert got("M1 truoc khi client 8 vao") == [1, 2, 3, 4, 5, 6, 7]

    print(); srv.join(8)
    srv.multicast(pub, "M2 co 8 thanh vien", clock(10, 0))
    assert got("M2 co 8 thanh vien") == list(range(1, 9))
    assert clients[8].open(clients[8].recorded[0]) is None
    print("[CHECK] Backward secrecy: Client_8 KHÔNG giải mã được M1 đã ghi lại.")

    print(); before = dict(clients[1].keys)
    srv.leave(7)
    assert clients[1].keys[1] != before[1]
    print("[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0_New.")
    srv.multicast(pub, "M3 sau khi client 7 roi", clock(11, 0))
    assert got("M3 sau khi client 7 roi") == [1, 2, 3, 4, 5, 6, 8]
    print("[CHECK] Forward secrecy: Client_7 nhận ciphertext M3 nhưng KHÔNG giải mã được.")

    print()
    assert not srv.multicast(sub, "M4", clock(10, 0))
    assert not srv.multicast(pub, "M5", clock(20, 0))
    assert srv.multicast(pub, "M6 dung 18:00", clock(18, 0))

    print("\n== Số khối rekey khi 1 người rời: LKH (2·log2 N - 1) so với gửi lẻ (N-1)")
    for n in (8, 64, 1024, 1_000_000):
        h = (n - 1).bit_length()
        print(f"   N={n:<9} LKH={2*h-1:<3} unicast={n-1}")

if __name__ == "__main__":
    main()
