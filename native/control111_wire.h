/* Bounded bplist control validation. No allocation, firmware or socket calls.
 * Only the two control commands observed on the pinned MIB2 are admitted.
 * The complete original body is forwarded; no capabilities are invented. */
#ifndef CONTROL111_WIRE_H
#define CONTROL111_WIRE_H
struct cw111 { const unsigned char *p;unsigned n,table,count,rs,os,top;unsigned char visit[256]; };
static unsigned cw111_be(const unsigned char *p,unsigned n) { unsigned v=0;while(n--)v=(v<<8)|*p++;return v; }
static int cw111_size(struct cw111 *x,unsigned at,unsigned *count,unsigned *head)
{
 unsigned c=x->p[at]&15,h=1,k;
 if(c==15) { if(at+2>x->table||(x->p[at+1]&0xf0)!=0x10||(x->p[at+1]&15)>2)return 0;
  k=1u<<(x->p[at+1]&15);h=2+k;if(at+h>x->table)return 0;c=cw111_be(x->p+at+2,k); }
 if(c>4096)return 0;*count=c;*head=h;return 1;
}
static unsigned cw111_off(struct cw111 *x,unsigned id) { return cw111_be(x->p+x->table+id*x->os,x->os); }
static int cw111_node(struct cw111 *x,unsigned id,unsigned depth)
{
 unsigned at,t,c=0,h=1,k,n=0,ref;
 if(id>=x->count||depth>16||x->visit[id]==1)return 0;if(x->visit[id]==2)return 1;
 at=cw111_off(x,id);if(at<8||at>=x->table)return 0;t=x->p[at]>>4;x->visit[id]=1;
 if(t==0) { if(x->p[at]!=8&&x->p[at]!=9&&x->p[at]!=0)return 0;n=1; }
 else if(t==1||t==2) { k=x->p[at]&15;if(k>3)return 0;n=1+(1u<<k); }
 else if(t==4||t==5||t==6||t==10||t==13) {
  if(!cw111_size(x,at,&c,&h))return 0;
  if(t==10||t==13) { if(c>(t==13?16u:32u))return 0;n=h+c*x->rs*(t==13?2u:1u); }
  else n=h+c*(t==6?2u:1u);
 } else return 0;
 if(n>x->table-at)return 0;
 if(t==10||t==13)for(k=0;k<c*(t==13?2u:1u);k++) {
  ref=cw111_be(x->p+at+h+k*x->rs,x->rs);if(!cw111_node(x,ref,depth+1))return 0;
 }
 x->visit[id]=2;return 1;
}
static int cw111_equal(struct cw111 *x,unsigned id,const char *s)
{
 unsigned at,c,h,i;if(id>=x->count)return 0;at=cw111_off(x,id);
 if((x->p[at]>>4)!=5||!cw111_size(x,at,&c,&h))return 0;
 for(i=0;i<c;i++)if(!s[i]||x->p[at+h+i]!=(unsigned char)s[i])return 0;return s[c]==0;
}
/* Reject duplicate keys, including unknown fields, before the native decoder. */
static int cw111_dict(struct cw111 *x,unsigned id,const char *key,unsigned *out)
{
 unsigned at,c,h,i,j,a,b,oa,ob,ca,cb,ha,hb;int found=0;
 if(id>=x->count)return -1;at=cw111_off(x,id);if(x->p[at]>>4!=13||!cw111_size(x,at,&c,&h))return -1;
 for(i=0;i<c;i++) {
  a=cw111_be(x->p+at+h+i*x->rs,x->rs);oa=cw111_off(x,a);
  if(x->p[oa]>>4!=5||!cw111_size(x,oa,&ca,&ha))return -1;
  for(j=0;j<i;j++) { unsigned k,eq=1;
   b=cw111_be(x->p+at+h+j*x->rs,x->rs);ob=cw111_off(x,b);cw111_size(x,ob,&cb,&hb);
   if(ca!=cb)continue;for(k=0;k<ca;k++)if(x->p[oa+ha+k]!=x->p[ob+hb+k])eq=0;if(eq)return -1;
  }
  if(cw111_equal(x,a,key)) { *out=cw111_be(x->p+at+h+(c+i)*x->rs,x->rs);found=1; }
 }
 return found;
}
#ifndef CW111_PARSER_ONLY
static int cw111_uint(struct cw111 *x,unsigned id,unsigned *v)
{
 unsigned at,k;if(id>=x->count)return 0;at=cw111_off(x,id);if(x->p[at]>>4!=1||(x->p[at]&15)>2)return 0;
 k=1u<<(x->p[at]&15);*v=cw111_be(x->p+at+1,k);return *v<0x80000000u;
}
/* Returns 1 showUI, 2 updateViewArea, 0 rejected. UUID must match the live HU. */
__attribute__((used,noinline)) static int control111_wire(const unsigned char *p,unsigned n,const char *uuid)
{
 struct cw111 x;unsigned i,k,type,params,id,index,at,c,h,v,seen=0;const unsigned char *t;int kind;
 if(!p||!uuid||n<40||n>4096)return 0;
 for(i=0;i<8;i++)if(p[i]!=(unsigned char)"bplist00"[i])return 0;
 t=p+n-32;for(i=0;i<6;i++)if(t[i])return 0;
 for(i=8;i<12;i++)if(t[i]||t[i+8]||t[i+16])return 0;
 x.p=p;x.n=n;x.os=t[6];x.rs=t[7];x.count=cw111_be(t+12,4);x.top=cw111_be(t+20,4);x.table=cw111_be(t+28,4);
 if(x.os<1||x.os>2||x.rs<1||x.rs>2||!x.count||x.count>256||x.top>=x.count||x.table<8||x.table>n-32||x.count*x.os!=n-32-x.table)return 0;
 for(i=0;i<256;i++)x.visit[i]=0;
 if(!cw111_node(&x,x.top,0)||cw111_dict(&x,x.top,"type",&type)!=1||cw111_dict(&x,x.top,"params",&params)!=1)return 0;
 kind=cw111_equal(&x,type,"showUI")?1:cw111_equal(&x,type,"updateViewArea")?2:0;if(!kind)return 0;
 if(cw111_dict(&x,params,"uuid",&id)!=1||!cw111_equal(&x,id,uuid))return 0;
 if(kind==1) {
  if(cw111_dict(&x,params,"url",&id)!=1)return 0;at=cw111_off(&x,id);
  if(x.p[at]>>4!=5||!cw111_size(&x,at,&c,&h)||!c||c>1024)return 0;
  for(i=0;i<c;i++)if(x.p[at+h+i]<32||x.p[at+h+i]>126)return 0;
 } else {
  if(cw111_dict(&x,params,"viewAreaIndex",&id)!=1||!cw111_uint(&x,id,&index)||index>=32)return 0;
  k=cw111_dict(&x,params,"animationDurationMillis",&id);if(k<0||(k&&(!cw111_uint(&x,id,&v)||v>10000)))return 0;
  k=cw111_dict(&x,params,"adjacentViewAreas",&id);if(k<0)return 0;
  if(k) { at=cw111_off(&x,id);if(x.p[at]>>4!=10||!cw111_size(&x,at,&c,&h))return 0;
   for(i=0;i<c;i++) { id=cw111_be(x.p+at+h+i*x.rs,x.rs);if(!cw111_uint(&x,id,&v)||v>=32||v==index||(seen&(1u<<v)))return 0;seen|=1u<<v; }
  }
 }
 return kind;
}
/* Diagnostic fields only, from the already admitted original dictionary.
 * Validate independently so malformed input cannot become a log overread. */
struct control111_detail { const unsigned char *url;unsigned url_length,view_area; };
static int control111_detail(const unsigned char *p,unsigned n,const char *uuid,struct control111_detail *out)
{
 struct cw111 x;const unsigned char *t;unsigned params,id,at,c,h;int kind=control111_wire(p,n,uuid);
 if(!kind||!out)return 0;
 t=p+n-32;x.p=p;x.n=n;x.os=t[6];x.rs=t[7];x.count=cw111_be(t+12,4);x.top=cw111_be(t+20,4);x.table=cw111_be(t+28,4);
 out->url=0;out->url_length=out->view_area=0;
 if(cw111_dict(&x,x.top,"params",&params)!=1)return 0;
 if(kind==1) {
  if(cw111_dict(&x,params,"url",&id)!=1)return 0;at=cw111_off(&x,id);
  if(!cw111_size(&x,at,&c,&h))return 0;out->url=p+at+h;out->url_length=c;
 } else if(cw111_dict(&x,params,"viewAreaIndex",&id)!=1||!cw111_uint(&x,id,&out->view_area))return 0;
 return kind;
}
#endif /* CW111_PARSER_ONLY */
#endif
