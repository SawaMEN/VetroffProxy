//go:build nss && cgo && linux

#include "bridge.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#include <nss.h>
#include <ssl.h>
#include <sslexp.h>
#include <sslproto.h>
#include <cert.h>
#include <keyhi.h>
#include <pk11pub.h>
#include <prerror.h>
#include <prnetdb.h>
#include <secerr.h>

/* These callbacks borrow C buffers only for the duration of the call. The
 * descriptor stores an opaque cgo handle, never a pointer into the Go heap. */
extern int ft_go_read(uintptr_t handle, void *buffer, int length);
extern int ft_go_write(uintptr_t handle, void *buffer, int length);
extern int ft_go_cert(uintptr_t handle, void *buffer, int length);
extern int ft_go_verify(uintptr_t handle);
extern void ft_go_server_name(uintptr_t handle, void *buffer, int length);
extern void ft_go_ticket(uintptr_t handle, void *buffer, int length, int64_t expires);

typedef struct { uintptr_t handle; PRNetAddr local,remote; } Layer;
static PRIOMethods methods;
static PRDescIdentity identity;
static Layer *layer(PRFileDesc *fd) { return (Layer *)fd->secret; }
static PRStatus close_layer(PRFileDesc *fd) {
 free(fd->secret); fd->secret=NULL; fd->dtor(fd); return PR_SUCCESS;
}
static PRInt32 receive(PRFileDesc *fd, void *buffer, PRInt32 length, PRIntn flags, PRIntervalTime timeout) {
 (void)timeout;
 if(flags!=0) {PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return -1;}
 int n=ft_go_read(layer(fd)->handle,buffer,length);
 if(n<0) PR_SetError(PR_IO_ERROR,0);
 return n;
}
static PRInt32 send_data(PRFileDesc *fd, const void *buffer, PRInt32 length, PRIntn flags, PRIntervalTime timeout) {
 (void)timeout;
 if(flags!=0) {PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return -1;}
 int n=ft_go_write(layer(fd)->handle,(void *)buffer,length);
 if(n<0) PR_SetError(PR_IO_ERROR,0);
 return n;
}
static PRInt32 read_data(PRFileDesc *fd,void *p,PRInt32 n){return receive(fd,p,n,0,PR_INTERVAL_NO_TIMEOUT);}
static PRInt32 write_data(PRFileDesc *fd,const void *p,PRInt32 n){return send_data(fd,p,n,0,PR_INTERVAL_NO_TIMEOUT);}
static PRStatus get_local(PRFileDesc *fd, PRNetAddr *addr){*addr=layer(fd)->local;return PR_SUCCESS;}
static PRStatus get_remote(PRFileDesc *fd, PRNetAddr *addr){*addr=layer(fd)->remote;return PR_SUCCESS;}
static PRStatus get_option(PRFileDesc *fd, PRSocketOptionData *data) {
 (void)fd;
 if(data->option==PR_SockOpt_Nonblocking){data->value.non_blocking=PR_FALSE;return PR_SUCCESS;}
 if(data->option==PR_SockOpt_NoDelay){data->value.no_delay=PR_TRUE;return PR_SUCCESS;}
 PR_SetError(PR_OPERATION_NOT_SUPPORTED_ERROR,0);return PR_FAILURE;
}
static PRStatus set_option(PRFileDesc *fd,const PRSocketOptionData *data){
 (void)fd;
 if(data->option==PR_SockOpt_Nonblocking&&!data->value.non_blocking)return PR_SUCCESS;
 if(data->option==PR_SockOpt_NoDelay&&data->value.no_delay)return PR_SUCCESS;
 PR_SetError(PR_OPERATION_NOT_SUPPORTED_ERROR,0);return PR_FAILURE;
}
static SECStatus authenticate(void *arg,PRFileDesc *fd,PRBool checksig,PRBool server){
 (void)checksig;
 if(server) return SECFailure;
 CERTCertList *chain=SSL_PeerCertificateChain(fd);
 if(!chain)return SECFailure;
 int count=0,ok=1;
 for(CERTCertListNode *node=CERT_LIST_HEAD(chain);!CERT_LIST_END(node,chain);node=CERT_LIST_NEXT(node)){
  if(++count>16 || node->cert->derCert.len>(1U<<20) ||
     !ft_go_cert((uintptr_t)arg,node->cert->derCert.data,(int)node->cert->derCert.len)){ok=0;break;}
 }
 CERT_DestroyCertList(chain);
 if(!ok||!ft_go_verify((uintptr_t)arg)){PR_SetError(SEC_ERROR_UNTRUSTED_CERT,0);return SECFailure;}
 return SECSuccess;
}
int ft_init(void){
 if(NSS_NoDB_Init(NULL)!=SECSuccess)return PR_GetError();
 if(NSS_SetDomesticPolicy()!=SECSuccess)return PR_GetError();
 identity=PR_GetUniqueIdentity("vetroff-go-io");
 methods=*PR_GetDefaultIOMethods();methods.file_type=PR_DESC_SOCKET_TCP;
 methods.close=close_layer;methods.read=read_data;methods.write=write_data;
 methods.recv=receive;methods.send=send_data;
 methods.getsockname=get_local;methods.getpeername=get_remote;
 methods.getsocketoption=get_option;methods.setsocketoption=set_option;
 return 0;
}
/* Socket-local preferences based on Firefox 162.0.1 and 158 measurements of
 * the measured TLS-1.3 ClientHello. No process-global cipher policy changes.
 * 4588 is the IANA X25519MLKEM768 group; the pinned NSS runtime implements it.
 * Numeric identifiers also allow building with Ubuntu 24.04's older headers.
 * NSS itself moves PKCS#1 schemes last under TLS-1.3-only policy; do not
 * bypass ssl3_FilterSigAlgs or advertise TLS 1.2 to change this ordering. */
static SECStatus firefox_preferences(PRFileDesc *fd) {
 const SSLNamedGroup groups[]={(SSLNamedGroup)4588,(SSLNamedGroup)29,
  (SSLNamedGroup)23,(SSLNamedGroup)24,(SSLNamedGroup)25};
 const SSLSignatureScheme signatures[]={(SSLSignatureScheme)1027,(SSLSignatureScheme)1283,
  (SSLSignatureScheme)1539,(SSLSignatureScheme)2052,(SSLSignatureScheme)2053,
  (SSLSignatureScheme)2054,(SSLSignatureScheme)1025,(SSLSignatureScheme)1281,
  (SSLSignatureScheme)1537,(SSLSignatureScheme)515,(SSLSignatureScheme)513};
 if(strcmp(NSS_GetVersion(),"3.130")!=0 && strcmp(NSS_GetVersion(),"3.135")!=0){PR_SetError(PR_OPERATION_NOT_SUPPORTED_ERROR,0);return SECFailure;}
 if(SSL_NamedGroupConfig(fd,groups,sizeof(groups)/sizeof(groups[0]))!=SECSuccess ||
    SSL_SendAdditionalKeyShares(fd,2)!=SECSuccess ||
    SSL_SignatureSchemePrefSet(fd,signatures,sizeof(signatures)/sizeof(signatures[0]))!=SECSuccess)return SECFailure;
 return SECSuccess;
}
static PRFileDesc *new_socket(uintptr_t handle,const char *local,const char *remote,int *error){
 PRFileDesc *fd=PR_CreateIOLayerStub(identity,&methods);
 if(!fd){*error=PR_GetError();return NULL;}
 Layer *data=calloc(1,sizeof(Layer));
 if(!data){fd->dtor(fd);*error=PR_OUT_OF_MEMORY_ERROR;return NULL;}
 data->handle=handle;fd->secret=(PRFilePrivate *)data;
 if(PR_StringToNetAddr(local,&data->local)!=PR_SUCCESS || PR_StringToNetAddr(remote,&data->remote)!=PR_SUCCESS){*error=PR_GetError();PR_Close(fd);return NULL;}
 PRFileDesc *secure=SSL_ImportFD(NULL,fd);
 if(!secure){*error=PR_GetError();PR_Close(fd);return NULL;}
 return secure;
}
PRFileDesc *ft_new(uintptr_t handle,const char *name,const char *local,const char *remote,const char *protocol,int profile,int *error){
 PRFileDesc *fd=new_socket(handle,local,remote,error);
 if(!fd)return NULL;
 SSLVersionRange range={SSL_LIBRARY_VERSION_TLS_1_3,SSL_LIBRARY_VERSION_TLS_1_3};
 unsigned char alpn[10]; size_t protocol_len=strlen(protocol);
 if(protocol_len!=0 && protocol_len!=2 && protocol_len!=8){*error=PR_PROTOCOL_NOT_SUPPORTED_ERROR;PR_Close(fd);return NULL;}
 alpn[0]=(unsigned char)protocol_len;memcpy(alpn+1,protocol,protocol_len);
 if(SSL_OptionSet(fd,SSL_SECURITY,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_HANDSHAKE_AS_CLIENT,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_NO_CACHE,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_ENABLE_SESSION_TICKETS,PR_FALSE)!=SECSuccess ||
    SSL_VersionRangeSet(fd,&range)!=SECSuccess ||
    SSL_SetURL(fd,name)!=SECSuccess ||
    (protocol_len && SSL_SetNextProtoNego(fd,alpn,(unsigned int)protocol_len+1)!=SECSuccess) ||
    SSL_AuthCertificateHook(fd,authenticate,(void *)handle)!=SECSuccess ||
    (profile!=0 && (profile!=1 || firefox_preferences(fd)!=SECSuccess)) ||
    SSL_ResetHandshake(fd,PR_FALSE)!=SECSuccess){*error=PR_GetError();PR_Close(fd);return NULL;}
 return fd;
}
/* Install the supplied leaf-first chain and an ephemeral PKCS#8 private key.
 * NSS copies the chain and retains its own key reference; the input buffers
 * are borrowed only during this call. No database or permanent key is used. */
static int unpack_server_chain(const unsigned char *packed,unsigned int length,SECItem certs[16]){
 int count=0;
 while(length){
  if(length<4 || count==16){PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return -1;}
  unsigned int n=((unsigned int)packed[0]<<24)|((unsigned int)packed[1]<<16)|((unsigned int)packed[2]<<8)|packed[3];
  packed+=4;length-=4;
  if(!n || n>length || n>(1U<<20)){PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return -1;}
  certs[count++]=(SECItem){siBuffer,(unsigned char *)packed,n};
  packed+=n;length-=n;
 }
 if(!count){PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return -1;}
 return count;
}
static SECStatus configure_server_cert(PRFileDesc *fd,const unsigned char *packed,unsigned int length,const unsigned char *private_key,unsigned int key_len){
 SECItem certs[16];
 int count=unpack_server_chain(packed,length,certs);
 if(count<0)return SECFailure;
 if(!key_len || key_len>(1U<<20)){PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);return SECFailure;}
 CERTCertificate *cert=CERT_NewTempCertificate(CERT_GetDefaultCertDB(),&certs[0],NULL,PR_FALSE,PR_TRUE);
 if(!cert)return SECFailure;
 PK11SlotInfo *slot=PK11_GetInternalKeySlot();
 SECKEYPrivateKey *key=NULL;
 SECStatus result=SECFailure;
 if(slot){
  SECItem der={siBuffer,(unsigned char *)private_key,key_len};
  if(PK11_ImportDERPrivateKeyInfoAndReturnKey(slot,&der,NULL,NULL,PR_FALSE,PR_FALSE,KU_ALL,&key,NULL)==SECSuccess){
   CERTCertificateList chain={0};
   chain.certs=certs;chain.len=count;
   SSLExtraServerCertData extra={0};
   extra.authType=ssl_auth_null;extra.certChain=&chain;
   result=SSL_ConfigServerCert(fd,cert,key,&extra,sizeof(extra));
  }
 }
 int error=PR_GetError();
 if(key)SECKEY_DestroyPrivateKey(key);
 if(slot)PK11_FreeSlot(slot);
 CERT_DestroyCertificate(cert);
 if(result!=SECSuccess)PR_SetError(error,0);
 return result;
}
/* Check the same native key/certificate configuration without binding or
 * connecting a network socket. Used before publishing a reload snapshot. */
int ft_validate_server_cert(const unsigned char *chain,unsigned int chain_len,const unsigned char *key,unsigned int key_len,int *error){
 PRFileDesc *raw=PR_NewTCPSocket();
 if(!raw){*error=PR_GetError();return -1;}
 PRFileDesc *fd=SSL_ImportFD(NULL,raw);
 if(!fd){*error=PR_GetError();PR_Close(raw);return -1;}
 SECStatus result=configure_server_cert(fd,chain,chain_len,key,key_len);
 if(result!=SECSuccess)*error=PR_GetError();
 PR_Close(fd);
 return result==SECSuccess?0:-1;
}
/* Named NSS identities are needed by nss-rs Server::new (Neqo). Unlike
 * transient TLS socket keys, that API requires a certificate on a named
 * token and an associated PKCS#11 key. The caller supplies a private RAM
 * directory and random PIN; never modify the default NSS database. */
int ft_probe_server_identity(const char *nickname,int *error){
 CERTCertificate *cert=PK11_FindCertFromNickname(nickname,NULL);
 if(!cert){*error=PR_GetError();return -1;}
 SECKEYPrivateKey *key=PK11_FindKeyByAnyCert(cert,NULL);
 SECStatus result=SECFailure;
 PRFileDesc *raw=NULL,*fd=NULL;
 if(key){
  raw=PR_NewTCPSocket();
  if(raw){
   fd=SSL_ImportFD(NULL,raw);
   if(fd)result=SSL_ConfigServerCert(fd,cert,key,NULL,0);
  }
 }
 if(result!=SECSuccess)*error=PR_GetError();
 if(fd)PR_Close(fd);
 else if(raw)PR_Close(raw);
 if(key)SECKEY_DestroyPrivateKey(key);
 CERT_DestroyCertificate(cert);
 return result==SECSuccess?0:-1;
}
void *ft_register_server_identity(const char *spec,const char *pin,const char *nickname,
 const unsigned char *packed,unsigned int length,const unsigned char *private_key,unsigned int key_len,int *error){
 SECItem certs[16];
 int count=unpack_server_chain(packed,length,certs);
 if(count<0 || !key_len || key_len>(1U<<20)){*error=PR_INVALID_ARGUMENT_ERROR;return NULL;}
 PK11SlotInfo *slot=SECMOD_OpenUserDB(spec);
 if(!slot){*error=PR_GetError();return NULL;}
 SECKEYPrivateKey *key=NULL;
 CERTCertificate *cert=NULL;
 int success=0;
 if(!PK11_NeedUserInit(slot)){PR_SetError(PR_INVALID_ARGUMENT_ERROR,0);goto cleanup;}
 if(PK11_InitPin(slot,NULL,pin)!=SECSuccess ||
    PK11_CheckUserPassword(slot,pin)!=SECSuccess)goto cleanup;
 SECItem der={siBuffer,(unsigned char *)private_key,key_len};
 if(PK11_ImportDERPrivateKeyInfoAndReturnKey(slot,&der,NULL,NULL,PR_TRUE,PR_TRUE,KU_ALL,&key,NULL)!=SECSuccess)goto cleanup;
 /* Intermediates are deliberately imported without trust attributes. */
 for(int i=1;i<count;i++){
  char label[32];
  snprintf(label,sizeof(label),"chain-%d",i);
  cert=CERT_NewTempCertificate(CERT_GetDefaultCertDB(),&certs[i],NULL,PR_FALSE,PR_TRUE);
  if(!cert)goto cleanup;
  if(PK11_ImportCert(slot,cert,CK_INVALID_HANDLE,label,PR_FALSE)!=SECSuccess)goto cleanup;
  CERT_DestroyCertificate(cert);cert=NULL;
 }
 cert=CERT_NewTempCertificate(CERT_GetDefaultCertDB(),&certs[0],NULL,PR_FALSE,PR_TRUE);
 if(!cert)goto cleanup;
 char label[]="server";
 if(PK11_ImportCertForKeyToSlot(slot,cert,label,PR_FALSE,NULL)!=SECSuccess)goto cleanup;
 if(ft_probe_server_identity(nickname,error)<0){PR_SetError(*error,0);goto cleanup;}
 success=1;
cleanup:
 if(!success)*error=PR_GetError();
 if(cert)CERT_DestroyCertificate(cert);
 if(key)SECKEY_DestroyPrivateKey(key);
 if(success)return slot;
 SECMOD_CloseUserDB(slot);
 PK11_FreeSlot(slot);
 return NULL;
}
int ft_close_server_identity(void *identity,int *error){
 PK11SlotInfo *slot=(PK11SlotInfo *)identity;
 if(SECMOD_CloseUserDB(slot)!=SECSuccess){*error=PR_GetError();return -1;}
 PK11_FreeSlot(slot);
 return 0;
}
/* Static certificate selection matches CertificateStore.Get. Capture SNI
 * only as request metadata; never trust it for authorization. */
static PRInt32 server_name(PRFileDesc *fd,const SECItem *names,PRUint32 count,void *arg){
 (void)fd;
 for(PRUint32 i=0;i<count;i++){
  if(names[i].type!=0)continue; /* host_name (RFC 6066) */
  if(!names[i].len || names[i].len>255 || memchr(names[i].data,0,names[i].len))return SSL_SNI_SEND_ALERT;
  ft_go_server_name((uintptr_t)arg,names[i].data,(int)names[i].len);
  break;
 }
 return SSL_SNI_CURRENT_CONFIG_IS_USED;
}
PRFileDesc *ft_server_new(uintptr_t handle,const char *local,const char *remote,const unsigned char *alpn,unsigned int alpn_len,const unsigned char *chain,unsigned int chain_len,const unsigned char *key,unsigned int key_len,int *error){
 PRFileDesc *fd=new_socket(handle,local,remote,error);
 if(!fd)return NULL;
 SSLVersionRange range={SSL_LIBRARY_VERSION_TLS_1_3,SSL_LIBRARY_VERSION_TLS_1_3};
 if(SSL_OptionSet(fd,SSL_SECURITY,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_HANDSHAKE_AS_SERVER,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_REQUEST_CERTIFICATE,PR_FALSE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_NO_CACHE,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_ENABLE_SESSION_TICKETS,PR_FALSE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_ENABLE_0RTT_DATA,PR_FALSE)!=SECSuccess ||
    SSL_VersionRangeSet(fd,&range)!=SECSuccess ||
    SSL_SetNextProtoNego(fd,alpn,alpn_len)!=SECSuccess ||
    (chain ? configure_server_cert(fd,chain,chain_len,key,key_len)!=SECSuccess
           : (chain_len || key || key_len || !ft_reality_available())) ||
    SSL_SNISocketConfigHook(fd,server_name,(void *)handle)!=SECSuccess ||
    SSL_ResetHandshake(fd,PR_TRUE)!=SECSuccess){*error=PR_GetError();PR_Close(fd);return NULL;}
 return fd;
}
int ft_server_handshake(PRFileDesc *fd,uint16_t *cipher,int *error){
 if(SSL_ForceHandshake(fd)!=SECSuccess){*error=PR_GetError();return -1;}
 SSLNextProtoState state;unsigned char proto[16];unsigned int length=0;
 SSLChannelInfo info={0};
 if(SSL_GetChannelInfo(fd,&info,sizeof(info))!=SECSuccess){*error=PR_GetError();return -1;}
 if(info.protocolVersion!=SSL_LIBRARY_VERSION_TLS_1_3 || info.resumed || info.earlyDataAccepted){
  *error=PR_PROTOCOL_NOT_SUPPORTED_ERROR;return -1;
 }
 *cipher=info.cipherSuite;
 if(SSL_GetNextProto(fd,&state,proto,&length,sizeof(proto))!=SECSuccess){*error=PR_GetError();return -1;}
 /* An HTTP/1.1-only peer may omit ALPN. Go checks whether the listener
  * allows that protocol; no-overlap and other reported states still fail. */
 if(state==SSL_NEXT_PROTO_NO_SUPPORT && length==0)return 0;
 if(state!=SSL_NEXT_PROTO_NEGOTIATED){*error=PR_PROTOCOL_NOT_SUPPORTED_ERROR;return -1;}
 if(length==2 && memcmp(proto,"h2",2)==0)return 1;
 if(length==8 && memcmp(proto,"http/1.1",8)==0)return 2;
 *error=PR_PROTOCOL_NOT_SUPPORTED_ERROR;return -1;
}
int ft_handshake(PRFileDesc *fd,const char *protocol,int *error){
 if(SSL_ForceHandshake(fd)!=SECSuccess){*error=PR_GetError();return -1;}
 SSLNextProtoState state;unsigned char proto[16];unsigned int length=0;
 if(SSL_GetNextProto(fd,&state,proto,&length,sizeof(proto))!=SECSuccess ||
    (*protocol ? (state!=SSL_NEXT_PROTO_SELECTED || length!=strlen(protocol) || memcmp(proto,protocol,length)!=0)
               : (state!=SSL_NEXT_PROTO_NO_SUPPORT || length!=0))){*error=PR_PROTOCOL_NOT_SUPPORTED_ERROR;return -1;}
 return 0;
}
static SECStatus ticket(PRFileDesc *fd,const PRUint8 *data,unsigned int length,void *arg){
 (void)fd;
 if(length==0 || length>(64U<<10))return SECSuccess;
 SSLResumptionTokenInfo info={0};
 if(SSL_GetResumptionTokenInfo(data,length,&info,sizeof(info))!=SECSuccess)return SECSuccess;
 ft_go_ticket((uintptr_t)arg,(void *)data,(int)length,info.expirationTime);
 SSL_DestroyResumptionTokenInfo(&info);
 return SECSuccess;
}
int ft_sessions(PRFileDesc *fd,uintptr_t handle,const void *token,unsigned int length){
 /* External callback replaces NSS's process-wide client cache. Never use 0-RTT. */
 char peer[64];
 snprintf(peer,sizeof(peer),"vetroff-external-%" PRIuPTR,handle);
 if(SSL_SetSockPeerID(fd,peer)!=SECSuccess ||
    SSL_SetResumptionTokenCallback(fd,ticket,(void *)handle)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_ENABLE_0RTT_DATA,PR_FALSE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_ENABLE_SESSION_TICKETS,PR_TRUE)!=SECSuccess ||
    SSL_OptionSet(fd,SSL_NO_CACHE,PR_FALSE)!=SECSuccess)return -1;
 if(length && SSL_SetResumptionToken(fd,token,length)!=SECSuccess)return 1;
 return 0;
}
int ft_resumed(PRFileDesc *fd){
 SSLChannelInfo info={0};
 if(SSL_GetChannelInfo(fd,&info,sizeof(info))!=SECSuccess || info.earlyDataAccepted)return -1;
 return info.resumed ? 1 : 0;
}
int ft_read(PRFileDesc *fd,void *buffer,int length,int *error){int n=PR_Read(fd,buffer,length);if(n<0)*error=PR_GetError();return n;}
int ft_write(PRFileDesc *fd,const void *buffer,int length,int *error){int n=PR_Write(fd,buffer,length);if(n<0)*error=PR_GetError();return n;}
void ft_close(PRFileDesc *fd){PR_Close(fd);}
const char *ft_version(void){return NSS_GetVersion();}

/* Private v1 ABI supplied only by the pinned experimental NSS build. */
typedef int (*reality_hook)(void *,int,const unsigned char *,unsigned int,unsigned char *,unsigned int);
typedef SECStatus (*reality_install)(PRFileDesc *,reality_hook,void *,const unsigned char *);
extern int ft_go_reality(uintptr_t,int,unsigned char *,unsigned int,unsigned char *,unsigned int);
static int reality_step(void *arg,int op,const unsigned char *in,unsigned int size,unsigned char *out,unsigned int cap){
 return ft_go_reality((uintptr_t)arg,op,(unsigned char *)in,size,out,cap);
}
int ft_reality_available(void){
 return strcmp(NSS_GetVersion(),"3.135")==0 && SSL_GetExperimentalAPI("SSL_VetroffRealityV1")!=NULL;
}
int ft_reality_enable(PRFileDesc *fd,uintptr_t handle,const unsigned char *key){
 if(!ft_reality_available())return 0;
 reality_install install=(reality_install)SSL_GetExperimentalAPI("SSL_VetroffRealityV1");
 const SSLNamedGroup groups[]={(SSLNamedGroup)4588,(SSLNamedGroup)29,(SSLNamedGroup)23,
                                (SSLNamedGroup)24,(SSLNamedGroup)25};
 if(SSL_OptionSet(fd,SSL_ENABLE_0RTT_DATA,PR_FALSE)!=SECSuccess ||
    SSL_NamedGroupConfig(fd,groups,sizeof(groups)/sizeof(groups[0]))!=SECSuccess)return 0;
 if(key && (SSL_SendAdditionalKeyShares(fd,2)!=SECSuccess ||
            SSL_OptionSet(fd,SSL_ENABLE_TLS13_COMPAT_MODE,PR_TRUE)!=SECSuccess))return 0;
 return install(fd,reality_step,(void *)handle,key)==SECSuccess;
}

/* The raw TLS callback is installed on the current Neqo actor thread only.
 * Each socket owns a separate handle until NSS destroys that socket. */
typedef void *(*reality_open)(void *,PRBool,unsigned char *);
typedef SECStatus (*reality_scope)(reality_open,reality_hook,void *);
extern uintptr_t ft_go_quic_open(uintptr_t,int,unsigned char *);
extern int ft_go_quic_step(uintptr_t,int,unsigned char *,unsigned int,unsigned char *,unsigned int);
static void *quic_open(void *owner, PRBool server, unsigned char *key){
 return (void *)ft_go_quic_open((uintptr_t)owner,server,key);
}
static int quic_step(void *arg,int op,const unsigned char *in,unsigned int size,unsigned char *out,unsigned int cap){
 return ft_go_quic_step((uintptr_t)arg,op,(unsigned char *)in,size,out,cap);
}
int ft_reality_quic_available(void){
 return ft_reality_available() && SSL_GetExperimentalAPI("SSL_VetroffRealityQUICV1")!=NULL;
}
int ft_reality_quic_scope(uintptr_t owner){
 if(!ft_reality_quic_available())return 0;
 reality_scope install=(reality_scope)SSL_GetExperimentalAPI("SSL_VetroffRealityQUICV1");
 return install(owner?quic_open:NULL,owner?quic_step:NULL,(void *)owner)==SECSuccess;
}
