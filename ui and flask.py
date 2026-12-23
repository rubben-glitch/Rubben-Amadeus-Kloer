import os, secrets
from functools import wraps
from pathlib import Path
import psycopg
from psycopg.rows import dict_row
from flask import Flask, g, render_template, request, redirect, session, flash, abort
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
DB_URL = os.environ.get("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/peminjaman")
app.jinja_env.globals["csrf"] = lambda: Markup(f'<input type="hidden" name="csrf" value="{session["csrf"]}">')

def db():
    if "db" not in g:
        g.db = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    return g.db

@app.teardown_appcontext
def close(_):
    if c := g.pop("db", None): c.close()

def q(sql, *p): return db().execute(sql, p).fetchall()
def one(sql, *p): return db().execute(sql, p).fetchone()
def run(sql, *p): db().execute(sql, p)

@app.before_request
def cek_csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def role(r):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            return f(*a, **k) if session.get("role") == r else redirect("/")
        return w
    return deco

TERSEDIA = """SELECT u.id, u.kode_aset, b.nama, l.nama AS lokasi FROM unit_barang u
JOIN barang b ON b.id=u.id_barang JOIN lokasi l ON l.id=u.id_lokasi
WHERE u.kondisi='baik'
AND NOT EXISTS(SELECT 1 FROM peminjaman p WHERE p.id_unit=u.id AND p.tgl_kembali IS NULL AND p.persetujuan<>'ditolak')
AND NOT EXISTS(SELECT 1 FROM perawatan r WHERE r.id_unit=u.id AND r.status='proses')
ORDER BY u.kode_aset"""

PINJAM = """SELECT p.*, m.nama AS peminjam, u.kode_aset, b.nama AS barang,
(p.tgl_kembali IS NULL AND p.persetujuan='disetujui' AND p.tgl_jatuh_tempo<CURRENT_DATE) AS telat,
p.tgl_pinjam<=CURRENT_DATE AS mulai
FROM peminjaman p JOIN peminjam m ON m.id=p.id_peminjam
JOIN unit_barang u ON u.id=p.id_unit JOIN barang b ON b.id=u.id_barang """

PENYETUJU = """SELECT m.id, m.nama FROM peminjam m JOIN jenis_peminjam j ON j.id=m.id_jenis
WHERE j.nama='Dosen' AND m.status_aktif='aktif' AND m.id<>%s"""

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        admin = request.form["peran"] == "admin"
        u = one("SELECT id,nama,password_hash FROM petugas WHERE nip=%s" if admin else
                "SELECT id,nama,password_hash FROM peminjam WHERE no_kartu=%s AND status_aktif='aktif'",
                request.form["nomor"])
        if u and u["password_hash"] and check_password_hash(u["password_hash"], request.form["password"]):
            session.clear()
            session.update(uid=u["id"], nama=u["nama"], role="admin" if admin else "user")
            return redirect("/admin" if admin else "/user")
        flash("Nomor atau password salah.")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/user")
@role("user")
def user():
    me = session["uid"]
    return render_template("user.html", unit=q(TERSEDIA), penyetuju=q(PENYETUJU, me),
        riwayat=q(PINJAM + "WHERE p.id_peminjam=%s ORDER BY p.id DESC", me),
        antrian=q(PINJAM + "WHERE p.id_penyetuju=%s AND p.persetujuan='menunggu' ORDER BY p.tgl_pinjam", me),
        denda=one("""SELECT COALESCE(SUM(d.jumlah),0) AS total FROM denda d JOIN peminjaman p ON p.id=d.id_peminjaman
                     WHERE p.id_peminjam=%s AND d.status='belum dibayar'""", me))

@app.post("/ajukan")
@role("user")
def ajukan():
    f, me = request.form, session["uid"]
    unit, setuju = f.get("unit", type=int), f.get("penyetuju", type=int)
    petugas = one("SELECT id FROM petugas ORDER BY id LIMIT 1")  # sementara, diganti saat diproses
    if not (petugas and any(u["id"] == unit for u in q(TERSEDIA))
            and any(m["id"] == setuju for m in q(PENYETUJU, me))):
        flash("Unit atau penyetuju tidak valid.")
        return redirect("/user")
    try:
        run("""INSERT INTO peminjaman(id_peminjam,id_unit,id_petugas,id_penyetuju,tujuan,
               tgl_pengajuan,tgl_pinjam,tgl_jatuh_tempo,kondisi_pinjam)
               VALUES(%s,%s,%s,%s,%s,CURRENT_DATE,%s,%s,'baik')""",
            me, unit, petugas["id"], setuju, f["tujuan"], f["pinjam"], f["tempo"])
        flash("Pengajuan terkirim.")
    except psycopg.errors.UniqueViolation:
        flash("Kamu masih punya transaksi aktif, atau unit baru saja diambil orang lain.")
    except psycopg.errors.CheckViolation:
        flash("Tanggal pinjam minimal H+3 dan jatuh tempo tidak boleh sebelum tanggal pinjam.")
    except psycopg.DataError:
        flash("Tanggal atau tujuan tidak valid.")
    return redirect("/user")

@app.post("/putuskan/<int:pid>")
@role("user")
def putuskan(pid):
    hasil, me = request.form["hasil"], session["uid"]
    if hasil not in ("disetujui", "ditolak"): abort(400)
    run("""UPDATE peminjaman SET persetujuan=%s WHERE id=%s AND id_penyetuju=%s
           AND id_peminjam<>%s AND persetujuan='menunggu'""", hasil, pid, me, me)
    return redirect("/user")

@app.route("/admin")
@role("admin")
def admin():
    stat = one("""SELECT (SELECT COUNT(*) FROM unit_barang) AS "Total unit",
      (SELECT COUNT(*) FROM peminjaman WHERE persetujuan='disetujui' AND tgl_kembali IS NULL) AS "Disetujui, belum kembali",
      (SELECT COUNT(*) FROM peminjaman WHERE persetujuan='menunggu') AS "Menunggu persetujuan",
      (SELECT COUNT(*) FROM denda WHERE status='belum dibayar') AS "Denda belum lunas" """)
    return render_template("admin.html", stat=stat,
        pinjam=q(PINJAM + "WHERE p.persetujuan<>'ditolak' AND p.tgl_kembali IS NULL ORDER BY p.tgl_jatuh_tempo"),
        tagihan=q("""SELECT 'denda' AS jenis, d.id, m.nama, d.jumlah::text AS ket FROM denda d
            JOIN peminjaman p ON p.id=d.id_peminjaman JOIN peminjam m ON m.id=p.id_peminjam WHERE d.status='belum dibayar'
            UNION ALL SELECT 'penggantian', x.id, m.nama, x.bentuk FROM penggantian x
            JOIN peminjaman p ON p.id=x.id_peminjaman JOIN peminjam m ON m.id=p.id_peminjam WHERE x.status='menunggu'"""),
        barang=q("SELECT id,nama FROM barang ORDER BY nama"), lokasi=q("SELECT id,nama FROM lokasi ORDER BY nama"))

@app.post("/kembali/<int:pid>")
@role("admin")
def kembali(pid):
    kondisi = request.form["kondisi"]
    if kondisi not in ("baik", "rusak"): abort(400)
    with db().transaction():
        p = one("""UPDATE peminjaman SET tgl_kembali=CURRENT_DATE, kondisi_kembali=%s, id_petugas=%s
            WHERE id=%s AND persetujuan='disetujui' AND tgl_kembali IS NULL AND tgl_pinjam<=CURRENT_DATE
            RETURNING id_unit, kondisi_pinjam, tgl_kembali>tgl_jatuh_tempo AS telat""", kondisi, session["uid"], pid)
        if p:
            run("UPDATE unit_barang SET kondisi=%s WHERE id=%s", kondisi, p["id_unit"])
            if p["telat"]: run("INSERT INTO denda(id_peminjaman) VALUES(%s)", pid)
            if kondisi == "rusak" and p["kondisi_pinjam"] == "baik":
                run("INSERT INTO penggantian(id_peminjaman,bentuk) VALUES(%s,'Perbaikan atau ganti unit')", pid)
    return redirect("/admin")

@app.post("/batal/<int:pid>")
@role("admin")
def batal(pid):
    run("""UPDATE peminjaman SET persetujuan='ditolak', id_petugas=%s WHERE id=%s AND tgl_kembali IS NULL
           AND persetujuan IN ('menunggu','disetujui')""", session["uid"], pid)
    return redirect("/admin")

@app.post("/selesai/<jenis>/<int:i>")
@role("admin")
def selesai(jenis, i):
    sql = {"denda": "UPDATE denda SET status='lunas' WHERE id=%s",
           "penggantian": "UPDATE penggantian SET status='selesai' WHERE id=%s"}.get(jenis)
    if not sql: abort(404)
    run(sql, i)
    return redirect("/admin")

@app.post("/unit")
@role("admin")
def tambah_unit():
    f = request.form
    try:
        run("INSERT INTO unit_barang(kode_aset,id_barang,id_lokasi) VALUES(%s,%s,%s)",
            f["kode"], f.get("barang", type=int), f.get("lokasi", type=int))
        flash("Unit ditambahkan.")
    except (psycopg.IntegrityError, psycopg.DataError):
        flash("Kode aset sudah dipakai atau data tidak valid.")
    return redirect("/admin")

@app.cli.command("init-db")
def init_db():
    """Jalankan sekali pada database kosong."""
    pw = generate_password_hash("rahasia123")
    with db().transaction():
        db().execute((Path(__file__).parent / "peminjamanbarang.sql").read_text())
        db().execute("""ALTER TABLE peminjam ADD password_hash TEXT; ALTER TABLE petugas ADD password_hash TEXT;
          INSERT INTO kategori(nama) VALUES('Elektronik');
          INSERT INTO barang(nama,id_kategori) VALUES('Proyektor',1),('Kamera',1);
          INSERT INTO lokasi(nama) VALUES('Gudang A');
          INSERT INTO unit_barang(kode_aset,id_barang,id_lokasi) VALUES('PRJ-001',1,1),('KMR-001',2,1);
          INSERT INTO jenis_peminjam(nama,jenis_kartu) VALUES('Mahasiswa','KTM'),('Dosen','Kartu Dosen');
          INSERT INTO peminjam(no_kartu,nama,id_jenis) VALUES('MHS001','Budi',1),('DSN001','Bu Sari',2);
          INSERT INTO petugas(nip,nama) VALUES('ADM001','Admin')""")
        run("UPDATE peminjam SET password_hash=%s", pw)
        run("UPDATE petugas SET password_hash=%s", pw)
    print("Database siap.")

# Kelola data master. Nama tabel dan kolom hanya berasal dari daftar ini.
MASTER = {
    "kategori": ("kategori", [("nama", "Nama", None)]),
    "barang": ("barang", [("nama", "Nama", None), ("id_kategori", "Kategori", "kategori")]),
    "lokasi": ("lokasi", [("nama", "Nama", None)]),
    "unit": ("unit_barang", [("kode_aset", "Kode aset", None), ("id_barang", "Barang", "barang"), ("id_lokasi", "Lokasi", "lokasi")]),
    "peminjam": ("peminjam", [("no_kartu", "No. kartu", None), ("nama", "Nama", None), ("id_jenis", "Jenis", "jenis_peminjam"),
                 ("status_aktif", "Status", ["aktif", "nonaktif"]), ("no_hp", "No. HP", None)]),
    "petugas": ("petugas", [("nip", "NIP", None), ("nama", "Nama", None), ("jabatan", "Jabatan", None)]),
}
AKUN = ("peminjam", "petugas")

def cfg(slug):
    if slug not in MASTER: abort(404)
    return MASTER[slug]

@app.route("/data/<slug>", methods=["GET", "POST"])
@role("admin")
def data(slug):
    tabel, fields = cfg(slug)
    cols = [c for c, _, _ in fields]
    if request.method == "POST":
        f = request.form
        names, val = list(cols), [f.get(c, "").strip() or None for c in cols]
        if slug in AKUN and f.get("password"):
            names.append("password_hash")
            val.append(generate_password_hash(f["password"]))
        rid = f.get("id", type=int)
        try:
            if rid:
                run(f"UPDATE {tabel} SET {','.join(n + '=%s' for n in names)} WHERE id=%s", *val, rid)
            else:
                run(f"INSERT INTO {tabel}({','.join(names)}) VALUES({','.join(['%s'] * len(names))})", *val)
            flash("Data disimpan.")
        except (psycopg.IntegrityError, psycopg.DataError):
            flash("Gagal: ada isian kosong, terlalu panjang, atau sudah dipakai.")
        return redirect(f"/data/{slug}")
    opsi = {}
    for c, _, ref in fields:
        if isinstance(ref, list): opsi[c] = [(x, x) for x in ref]
        elif ref: opsi[c] = [(r["id"], r["nama"]) for r in q(f"SELECT id,nama FROM {ref} ORDER BY nama")]
    sel = f"SELECT id,{','.join(cols)} FROM {tabel}"
    return render_template("data.html", slug=slug, fields=fields, opsi=opsi, akun=slug in AKUN,
        row=one(sel + " WHERE id=%s", request.args.get("edit", type=int)), rows=q(sel + " ORDER BY id"))

@app.post("/data/<slug>/hapus/<int:i>")
@role("admin")
def hapus(slug, i):
    tabel = cfg(slug)[0]
    if slug == "petugas" and i == session["uid"]:
        flash("Tidak bisa menghapus akun sendiri.")
    else:
        try:
            run(f"DELETE FROM {tabel} WHERE id=%s", i)
            flash("Data dihapus.")
        except psycopg.IntegrityError:
            flash("Tidak bisa dihapus karena masih dipakai data lain.")
    return redirect(f"/data/{slug}")

@app.route("/perawatan", methods=["GET", "POST"])
@role("admin")
def perawatan():
    bebas = """SELECT u.id, u.kode_aset, b.nama FROM unit_barang u JOIN barang b ON b.id=u.id_barang
        WHERE NOT EXISTS(SELECT 1 FROM peminjaman p WHERE p.id_unit=u.id AND p.tgl_kembali IS NULL AND p.persetujuan<>'ditolak')
        AND NOT EXISTS(SELECT 1 FROM perawatan r WHERE r.id_unit=u.id AND r.status='proses')"""
    if request.method == "POST":
        unit, keluhan = request.form.get("unit", type=int), request.form["keluhan"].strip()
        if keluhan and len(keluhan) <= 200 and any(u["id"] == unit for u in q(bebas)):
            run("INSERT INTO perawatan(id_unit,tgl_masuk,keluhan) VALUES(%s,CURRENT_DATE,%s)", unit, keluhan)
        else:
            flash("Unit atau keluhan tidak valid.")
        return redirect("/perawatan")
    return render_template("perawatan.html", unit=q(bebas), rows=q("""SELECT r.*, u.kode_aset FROM perawatan r
        JOIN unit_barang u ON u.id=r.id_unit ORDER BY r.id DESC"""))

@app.post("/perawatan/<int:i>/selesai")
@role("admin")
def perawatan_selesai(i):
    with db().transaction():
        r = one("UPDATE perawatan SET status='selesai' WHERE id=%s AND status='proses' RETURNING id_unit", i)
        if r: run("UPDATE unit_barang SET kondisi='baik' WHERE id=%s", r["id_unit"])
    return redirect("/perawatan")

@app.post("/perpanjang/<int:pid>")
@role("user")
def perpanjang(pid):
    run("""UPDATE peminjaman SET tgl_jatuh_tempo=tgl_jatuh_tempo+3, perpanjang=perpanjang+1
        WHERE id=%s AND id_peminjam=%s AND persetujuan='disetujui' AND tgl_kembali IS NULL AND perpanjang<1
        AND tgl_pinjam<=CURRENT_DATE AND tgl_jatuh_tempo>=CURRENT_DATE""", pid, session["uid"])
    return redirect("/user")
