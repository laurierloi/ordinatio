use ordinatio_bundle::*;
use std::process::{Command, Stdio};

fn files() -> Vec<(String, Vec<u8>)> {
    let long = format!("work/{}/{}.md", "d".repeat(90), "n".repeat(60));
    vec![
        ("work/a.md".into(), b"one\n".to_vec()),
        ("work/é.md".into(), vec![]),
        (long, vec![7; 512]),
        ("work/x.png".into(), (0..=255).cycle().take(100_000).collect()),
    ]
}

#[test]
fn comes_back_unchanged() {
    let a = write("{}", &files(), None).unwrap();
    assert_eq!(a, write("{}", &files(), None).unwrap(), "the same contents give the same bytes");
    let o = read(&a, 1 << 20).unwrap();
    assert_eq!((o.list.as_str(), o.files, o.signed_by), ("{}", files(), None));
    assert!(read(&a, 50_000).unwrap_err().0.contains("larger than"));
}

#[test]
fn signatures() {
    let (k, other) = (new_key().unwrap(), new_key().unwrap());
    let a = write("{\"a\":1}", &files(), Some(&k)).unwrap();
    assert_eq!(read(&a, 1 << 20).unwrap().signed_by, Some(public_name(&k).unwrap()));
    assert_ne!(public_name(&k).unwrap(), public_name(&other).unwrap());
    assert!(write("{}", &[], Some("no key")).is_err());
}

/// No damage may be accepted, and none may end the program.
#[test]
fn damage_is_noticed() {
    let k = new_key().unwrap();
    let a = write("{\"a\":1}", &files()[..2], Some(&k)).unwrap();
    for n in 0..a.len() {
        assert!(read(&a[..n], 1 << 20).is_err(), "cut at {n}");
    }
    for i in 0..a.len() {
        for bit in [1, 128] {
            let mut b = a.clone();
            b[i] ^= bit;
            if let Ok(o) = read(&b, 1 << 20) {
                // The files are compared with the list by whoever opens it.
                assert_eq!(o.list, "{\"a\":1}", "byte {i}");
            }
        }
    }
    assert!(read(&[a.clone(), a].concat(), 1 << 20).is_err());
}

/// Other programs can open it, and what they write with links in it is refused.
#[test]
fn python_reads_it() {
    let dir = std::env::temp_dir().join(format!("ord-bundle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.tar.zst"), write("{}", &files(), None).unwrap()).unwrap();
    let code = "\
import ctypes,os,sys,io,tarfile
try:
  import zstandard
  un=lambda b:zstandard.ZstdDecompressor().decompress(b,max_output_size=1<<20)
  pack=lambda b:zstandard.ZstdCompressor().compress(b)
except ImportError:
  n=['libzstd.so.1']+[d+'/libzstd.dylib' for d in os.environ.get('LIBRARY_PATH','').split(':') if d]
  z=next(ctypes.CDLL(x) for x in n if '/' not in x and sys.platform=='linux' or os.path.exists(x)); z.ZSTD_decompress.restype=ctypes.c_size_t; z.ZSTD_compress.restype=ctypes.c_size_t
  o=ctypes.create_string_buffer(1<<20)
  size=ctypes.c_size_t
  def un(b): n=z.ZSTD_decompress(o,size(1<<20),b,size(len(b))); return o.raw[:n]
  def pack(b): n=z.ZSTD_compress(o,size(1<<20),b,size(len(b)),3); return o.raw[:n]
d=un(open(sys.argv[1]+'/a.tar.zst','rb').read())
t=tarfile.open(fileobj=io.BytesIO(d)); print([(m.name,m.size,m.mtime) for m in t])
b=io.BytesIO(); t=tarfile.open(fileobj=b,mode='w',format=tarfile.USTAR_FORMAT)
i=tarfile.TarInfo('manifest.json'); i.size=2; t.addfile(i,io.BytesIO(b'{}'))
i=tarfile.TarInfo('documents/x'); i.type=tarfile.SYMTYPE; i.linkname='/etc/passwd'; t.addfile(i); t.close()
f=open(sys.argv[1]+'/b','wb'); f.write(pack(b.getvalue())); f.close()
";
    let Ok(o) = Command::new("python3").args(["-c", code]).arg(&dir).env("PYTHONUTF8", "1").stderr(Stdio::inherit()).output() else { return };
    let t = String::from_utf8(o.stdout).unwrap();
    assert!(t.contains("'documents/work/é.md', 0, 0") && t.contains(&"n".repeat(60)) && t.contains("100000"), "{t}");
    assert!(read(&std::fs::read(dir.join("b")).unwrap(), 1 << 20).unwrap_err().0.contains("unknown entry"));
    std::fs::remove_dir_all(dir).unwrap();
}
