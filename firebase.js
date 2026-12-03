// Ligação com o Firebase (login e banco de dados). Não é preciso alterar este arquivo:
// os dados do seu projeto ficam em config.js.
import {initializeApp} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {getAuth,initializeAuth,inMemoryPersistence,onAuthStateChanged,signInWithEmailAndPassword,createUserWithEmailAndPassword,sendPasswordResetEmail,signOut,updatePassword,getMultiFactorResolver,TotpMultiFactorGenerator,multiFactor,sendEmailVerification,reload} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';
import {initializeFirestore,persistentLocalCache,persistentMultipleTabManager,collection,doc,setDoc,updateDoc,deleteDoc,getDoc,onSnapshot,writeBatch} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js';

const CFG=window.APP_CONFIG||{};
const configurado=!!(CFG.firebase&&CFG.firebase.apiKey&&!/COLE/i.test(String(CFG.firebase.apiKey)));
let FB={ok:false,master:'',dominio:''};

if(configurado){
 const app=initializeApp(CFG.firebase);
 const auth=getAuth(app);
 let fs;
 try{fs=initializeFirestore(app,{localCache:persistentLocalCache({tabManager:persistentMultipleTabManager()})})}
 catch(e){fs=initializeFirestore(app,{})}
 // Sem internet, a gravação fica na fila do aparelho e sobe sozinha quando o sinal voltar.
 const fila=p=>Promise.race([p,new Promise(r=>setTimeout(r,2500))]);
 const wrap=s=>({docs:s.docs.map(d=>({id:d.id,exists:true,data:()=>d.data()})),metadata:{fromCache:s.metadata.fromCache}});
 const col=p=>({path:p,
  add:async d=>{const r=doc(collection(fs,p));await fila(setDoc(r,d));return{id:r.id}},
  doc:id=>{const r=id?doc(fs,p,id):doc(collection(fs,p));return{id:r.id,
   set:d=>fila(setDoc(r,d)),setAgora:d=>setDoc(r,d),update:d=>fila(updateDoc(r,d)),delete:()=>fila(deleteDoc(r)),
   get:async()=>{const s=await getDoc(r);return{exists:s.exists(),data:()=>s.data()}}}},
  onSnapshot:(n,e)=>onSnapshot(collection(fs,p),s=>n(wrap(s)),e)});
 let sec=null;
 FB={ok:true,db:{collection:col},
  master:String(CFG.master||'').trim().toLowerCase(),
  dominio:CFG.dominio||'usuarios.demandas.app',
  aoMudarLogin:f=>onAuthStateChanged(auth,f),
  entrar:(e,s)=>signInWithEmailAndPassword(auth,e,s),
  sair:()=>signOut(auth),
  criarMaster:(e,s)=>createUserWithEmailAndPassword(auth,e,s),
  resetMaster:e=>sendPasswordResetEmail(auth,e),
  trocarMinhaSenha:s=>updatePassword(auth.currentUser,s),
  // Cria o login do funcionário numa conexão separada, sem tirar o responsável do app.
  criarUsuarioSecundario:async(e,s)=>{if(!sec){sec=initializeAuth(initializeApp(CFG.firebase,'cadastro'),{persistence:inMemoryPersistence})}
   await createUserWithEmailAndPassword(sec,e,s);await signOut(sec)},
  // Verificação em duas etapas (Google Authenticator) do responsável
  resolverMfa:err=>getMultiFactorResolver(auth,err),
  concluirMfa:async(resolver,codigo)=>{const h=resolver.hints.find(x=>x.factorId===TotpMultiFactorGenerator.FACTOR_ID)||resolver.hints[0];
   return resolver.resolveSignIn(TotpMultiFactorGenerator.assertionForSignIn(h.uid,codigo))},
  tem2fa:async()=>{const t=await auth.currentUser.getIdTokenResult(true);return!!(t.claims.firebase&&t.claims.firebase.sign_in_second_factor)},
  inscrito2fa:()=>multiFactor(auth.currentUser).enrolledFactors.length>0,
  emailVerificado:async()=>{await reload(auth.currentUser);return auth.currentUser.emailVerified},
  enviarVerificacao:()=>sendEmailVerification(auth.currentUser),
  gerarSegredo:async()=>{const ses=await multiFactor(auth.currentUser).getSession();const sec=await TotpMultiFactorGenerator.generateSecret(ses);
   return{sec,url:sec.generateQrCodeUrl(auth.currentUser.email,'Demandas Semanais'),chave:sec.secretKey}},
  inscrever2fa:(sec,codigo)=>multiFactor(auth.currentUser).enroll(TotpMultiFactorGenerator.assertionForEnrollment(sec,codigo),'Google Authenticator'),
  lote:async itens=>{for(let i=0;i<itens.length;i+=400){const b=writeBatch(fs);itens.slice(i,i+400).forEach(([c,id,d])=>b.set(doc(fs,c,id),d));await fila(b.commit())}}
 };
}
export default FB;
