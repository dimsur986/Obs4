/* auth.js — Login Username/NIP + Password untuk INTRA-OBS & PACU
   Pasang: <script src="auth.js"></script> tepat sebelum </body> (setelah <script> utama). */
(function(){
'use strict';
const USERS_KEY='intra_obs_users_v1', SESSION_KEY='intra_obs_session_v1', LOCK_KEY='intra_obs_lock_v1';
const SESSION_HOURS=8, IDLE_MIN=30, MAX_FAIL=5, LOCK_MIN=5, ITER=150000, MIN_PW=8;
const ROLES={admin:'Admin',perawat:'Perawat Anestesi',dokter:'Dokter Anestesi'};
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const getUsers=()=>{try{return JSON.parse(localStorage.getItem(USERS_KEY))||[]}catch(_){return[]}};
const setUsers=u=>localStorage.setItem(USERS_KEY,JSON.stringify(u));
const b2h=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const newSalt=()=>b2h(crypto.getRandomValues(new Uint8Array(16)));
const toastMsg=m=>typeof toast==='function'?toast(m):alert(m);
let current=null;

async function hashPw(pw,salt){
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:ITER,hash:'SHA-256'},k,256);
  return b2h(bits);
}
async function makeUser({nama,nip,username,role,password}){
  const salt=newSalt();
  return {id:crypto.randomUUID(),nama,nip,username:username.toLowerCase(),role,salt,hash:await hashPw(password,salt),active:true,created:new Date().toISOString()};
}

/* ---------- CSS ---------- */
const style=document.createElement('style');
style.textContent=`
.auth-locked .app-header,.auth-locked .stepper,.auth-locked main{display:none!important}
#authOverlay{position:fixed;inset:0;z-index:200;background:linear-gradient(135deg,#102a43,#2878b8);display:none;align-items:center;justify-content:center;padding:16px}
#authOverlay.show{display:flex}
.auth-card{background:#fff;border-radius:16px;padding:26px;width:100%;max-width:400px;box-shadow:0 20px 50px rgba(0,0,0,.35)}
.auth-card .mark{width:48px;height:48px;border-radius:12px;background:#f4c542;color:#102a43;display:grid;place-items:center;font-weight:900;font-size:20px;margin-bottom:10px}
.auth-card h1{font-size:20px;margin:0 0 2px}
.auth-card .field{margin-bottom:12px}
.auth-err{display:none;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:9px 12px;border-radius:9px;font-size:12.5px;margin-bottom:12px}
.auth-pw{position:relative}.auth-pw button{position:absolute;right:4px;top:50%;transform:translateY(-50%);min-height:36px;border:0;background:none;font-size:16px}
.auth-user{display:flex;align-items:center;gap:8px;background:#183b56;border:1px solid #2c5282;padding:5px 10px;border-radius:8px;font-size:12px;color:#fff}
.auth-user small{color:#9fb3c8;display:block;font-size:10px}
#authAccount{z-index:150}
`;
document.head.appendChild(style);

/* ---------- Overlay login / setup ---------- */
const overlay=document.createElement('div');
overlay.id='authOverlay';
document.body.appendChild(overlay);

function pwField(id,label){
  return `<div class="field"><label>${label}</label><div class="auth-pw"><input id="${id}" type="password" autocomplete="current-password"><button type="button" aria-label="Tampilkan" onclick="const i=this.previousElementSibling;i.type=i.type==='password'?'text':'password'">👁</button></div></div>`;
}
function showAuth(){
  document.body.classList.add('auth-locked');
  const setup=getUsers().length===0;
  overlay.innerHTML=setup?`
   <form class="auth-card" id="authForm" autocomplete="off">
     <div class="mark">IO</div><h1>Pengaturan Awal</h1>
     <p class="sub" style="margin-bottom:14px">Belum ada akun. Buat akun <b>Admin</b> pertama.</p>
     <div class="auth-err" id="authErr"></div>
     <div class="field"><label>Nama Lengkap</label><input id="suNama"></div>
     <div class="field"><label>NIP</label><input id="suNip" inputmode="numeric"></div>
     <div class="field"><label>Username</label><input id="suUser" autocapitalize="none"></div>
     ${pwField('suPw','Password (min. '+MIN_PW+' karakter)')}
     ${pwField('suPw2','Ulangi Password')}
     <button class="btn primary" style="width:100%" type="submit">Buat Admin & Masuk</button>
   </form>`:`
   <form class="auth-card" id="authForm">
     <div class="mark">IO</div><h1>Masuk</h1>
     <p class="sub" style="margin-bottom:14px">INTRA-OBS & PACU — gunakan Username atau NIP.</p>
     <div class="auth-err" id="authErr"></div>
     <div class="field"><label>Username / NIP</label><input id="auId" autocomplete="username" autocapitalize="none" autofocus></div>
     ${pwField('auPw','Password')}
     <button class="btn primary" style="width:100%" type="submit">Masuk</button>
   </form>`;
  overlay.classList.add('show');
  $('authForm').addEventListener('submit',ev=>{ev.preventDefault();setup?doSetup():doLogin();});
}
function authErr(m){const b=$('authErr');b.textContent=m;b.style.display='block';}

async function doSetup(){
  const nama=$('suNama').value.trim(),nip=$('suNip').value.trim(),username=$('suUser').value.trim(),pw=$('suPw').value;
  if(!nama||!nip||!username) return authErr('Nama, NIP, dan username wajib diisi.');
  if(pw.length<MIN_PW) return authErr('Password minimal '+MIN_PW+' karakter.');
  if(pw!==$('suPw2').value) return authErr('Konfirmasi password tidak sama.');
  const u=await makeUser({nama,nip,username,role:'admin',password:pw});
  setUsers([u]);
  startSession(u);
}
async function doLogin(){
  const id=$('auId').value.trim().toLowerCase(),pw=$('auPw').value;
  if(!id||!pw) return authErr('Isi username/NIP dan password.');
  let lk={};try{lk=JSON.parse(localStorage.getItem(LOCK_KEY))||{}}catch(_){}
  if(lk.until&&Date.now()<lk.until) return authErr(`Terlalu banyak percobaan gagal. Coba lagi ${Math.ceil((lk.until-Date.now())/60000)} menit lagi.`);
  const u=getUsers().find(x=>x.username===id||String(x.nip).toLowerCase()===id);
  let ok=false;
  if(u&&u.active!==false) ok=(await hashPw(pw,u.salt))===u.hash; else await hashPw(pw,'x');
  if(!ok){
    const n=(lk.n||0)+1;
    localStorage.setItem(LOCK_KEY,JSON.stringify(n>=MAX_FAIL?{n:0,until:Date.now()+LOCK_MIN*60000}:{n}));
    return authErr(n>=MAX_FAIL?`Akun dikunci ${LOCK_MIN} menit.`:'Username/NIP atau password salah.');
  }
  localStorage.removeItem(LOCK_KEY);
  startSession(u);
}

/* ---------- Session ---------- */
function startSession(u){
  current={id:u.id,username:u.username,nama:u.nama,nip:u.nip,role:u.role,exp:Date.now()+SESSION_HOURS*3600e3,last:Date.now()};
  sessionStorage.setItem(SESSION_KEY,JSON.stringify(current));
  enterApp();
}
function enterApp(){
  overlay.classList.remove('show');overlay.innerHTML='';
  document.body.classList.remove('auth-locked');
  renderUserChip();
  if(current.role==='perawat'){ // isi otomatis bila kosong
    const n=$('nama_perawat_anestesi'),s=$('nomor_str_sip');
    if(n&&!n.disabled&&!n.value) n.value=current.nama;
  }
  window.scrollTo(0,0);
}
function logout(msg){
  current=null;sessionStorage.removeItem(SESSION_KEY);
  const m=$('authAccount');if(m)m.style.display='none';
  showAuth();
  if(msg) authErr(msg);
}
function restore(){
  try{
    const s=JSON.parse(sessionStorage.getItem(SESSION_KEY));
    const u=s&&getUsers().find(x=>x.id===s.id&&x.active!==false);
    if(u&&Date.now()<s.exp&&Date.now()-s.last<IDLE_MIN*60000){current={...s,nama:u.nama,role:u.role};return true;}
  }catch(_){}
  return false;
}
let lastTouch=0;
['click','keydown','touchstart','mousemove'].forEach(ev=>document.addEventListener(ev,()=>{
  if(!current||Date.now()-lastTouch<15000) return;
  lastTouch=Date.now();current.last=lastTouch;sessionStorage.setItem(SESSION_KEY,JSON.stringify(current));
},{passive:true}));
setInterval(()=>{
  if(current&&(Date.now()>current.exp||Date.now()-current.last>IDLE_MIN*60000)) logout('Sesi berakhir. Silakan masuk kembali.');
},30000);

/* ---------- Header chip + Akun ---------- */
function renderUserChip(){
  let chip=$('authChip');
  if(!chip){
    chip=document.createElement('div');chip.id='authChip';chip.className='auth-user';
    document.querySelector('.header-meta').prepend(chip);
  }
  chip.innerHTML=`<div><b>${esc(current.nama)}</b><small>${esc(ROLES[current.role]||current.role)} · ${esc(current.nip)}</small></div>
    <button class="btn small" id="authBtnAcc">⚙ Akun</button><button class="btn small" id="authBtnOut">Keluar</button>`;
  $('authBtnAcc').onclick=openAccount;
  $('authBtnOut').onclick=()=>logout();
}
function openAccount(){
  let m=$('authAccount');
  if(!m){m=document.createElement('div');m.id='authAccount';m.className='modal-backdrop';document.body.appendChild(m);}
  const admin=current.role==='admin';
  const rows=getUsers().map(u=>`<tr><td>${esc(u.nama)}<br><small>${esc(u.username)} · ${esc(u.nip)}</small></td><td>${esc(ROLES[u.role]||u.role)}</td>
    <td style="white-space:nowrap"><button class="btn small" data-act="reset" data-id="${u.id}">Reset PW</button>
    <button class="btn small outline-danger" data-act="del" data-id="${u.id}">Hapus</button></td></tr>`).join('');
  m.innerHTML=`<div class="modal">
    <div class="modal-head"><h3>Akun Saya</h3><button class="btn small" id="acClose">✕</button></div>
    <div class="auth-err" id="acErr"></div>
    <div class="grid-3">
      <div class="field"><label>Password Lama</label><input id="acOld" type="password"></div>
      <div class="field"><label>Password Baru</label><input id="acNew" type="password"></div>
      <div class="field"><label>&nbsp;</label><button class="btn primary" id="acChange">Ubah Password</button></div>
    </div>
    ${admin?`<h3 style="margin-top:20px">Kelola Pengguna</h3>
    <div class="table-wrap" style="margin-bottom:12px"><table><thead><tr><th>Pengguna</th><th>Peran</th><th>Aksi</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="grid-3">
      <div class="field"><label>Nama</label><input id="nuNama"></div>
      <div class="field"><label>NIP</label><input id="nuNip"></div>
      <div class="field"><label>Username</label><input id="nuUser" autocapitalize="none"></div>
      <div class="field"><label>Peran</label><select id="nuRole"><option value="perawat">Perawat Anestesi</option><option value="dokter">Dokter Anestesi</option><option value="admin">Admin</option></select></div>
      <div class="field"><label>Password Awal</label><input id="nuPw" type="password"></div>
      <div class="field"><label>&nbsp;</label><button class="btn primary" id="nuAdd">＋ Tambah Pengguna</button></div>
    </div>`:''}
  </div>`;
  m.style.display='flex';
  const err=t=>{const b=$('acErr');b.textContent=t;b.style.display='block';};
  $('acClose').onclick=()=>m.style.display='none';
  $('acChange').onclick=async()=>{
    const users=getUsers(),u=users.find(x=>x.id===current.id),np=$('acNew').value;
    if(await hashPw($('acOld').value,u.salt)!==u.hash) return err('Password lama salah.');
    if(np.length<MIN_PW) return err('Password baru minimal '+MIN_PW+' karakter.');
    u.salt=newSalt();u.hash=await hashPw(np,u.salt);setUsers(users);
    m.style.display='none';toastMsg('Password berhasil diubah');
  };
  if(admin){
    $('nuAdd').onclick=async()=>{
      const f={nama:$('nuNama').value.trim(),nip:$('nuNip').value.trim(),username:$('nuUser').value.trim(),role:$('nuRole').value,password:$('nuPw').value};
      if(!f.nama||!f.nip||!f.username) return err('Nama, NIP, dan username wajib diisi.');
      if(f.password.length<MIN_PW) return err('Password minimal '+MIN_PW+' karakter.');
      const users=getUsers();
      if(users.some(x=>x.username===f.username.toLowerCase()||x.nip===f.nip)) return err('Username atau NIP sudah terdaftar.');
      users.push(await makeUser(f));setUsers(users);openAccount();toastMsg('Pengguna ditambahkan');
    };
    m.querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{
      const users=getUsers(),u=users.find(x=>x.id===b.dataset.id);
      if(b.dataset.act==='reset'){
        const np=prompt('Password baru untuk '+u.nama+' (min. '+MIN_PW+' karakter):');
        if(!np) return;
        if(np.length<MIN_PW) return err('Password minimal '+MIN_PW+' karakter.');
        u.salt=newSalt();u.hash=await hashPw(np,u.salt);setUsers(users);toastMsg('Password direset');
      }else{
        if(u.id===current.id) return err('Tidak dapat menghapus akun yang sedang dipakai.');
        if(u.role==='admin'&&users.filter(x=>x.role==='admin').length<2) return err('Minimal harus ada satu Admin.');
        if(!confirm('Hapus pengguna '+u.nama+'?')) return;
        setUsers(users.filter(x=>x.id!==u.id));openAccount();
      }
    });
  }
}

/* ---------- Init ---------- */
window.Auth={get user(){return current},logout};
if(!window.crypto||!crypto.subtle){
  document.body.classList.add('auth-locked');
  overlay.innerHTML='<div class="auth-card"><h1>Tidak didukung</h1><p class="sub">Login memerlukan koneksi HTTPS (atau localhost). Buka aplikasi lewat alamat https://.</p></div>';
  overlay.classList.add('show');
}else if(restore()) enterApp(); else showAuth();
})();
