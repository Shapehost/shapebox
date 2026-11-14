export class AccountPasswordUI {
  constructor({element, request, signedOut}) {
    this.el=element; this.request=request; this.signedOut=signedOut; this.revision=0; this.busy=false;
    this.submit=event=>{event.preventDefault();void this.change();};
    this.el('account-password-form').addEventListener('submit',this.submit);
  }
  clear(){for(const id of ['account-current','account-new','account-confirm'])this.el(id).value='';}
  reset(){this.revision++;this.busy=false;this.clear();this.el('account-change').disabled=false;this.el('account-status').textContent='';}
  dispose(){this.reset();this.el('account-password-form').removeEventListener('submit',this.submit);}
  async change(){
    if(this.busy)return;
    const current=this.el('account-current').value,next=this.el('account-new').value,confirm=this.el('account-confirm').value;
    this.clear();
    if(next!==confirm){this.el('account-status').textContent='New passwords do not match. Enter them again.';return;}
    if(!current||!next){this.el('account-status').textContent='Enter your current and new password.';return;}
    const revision=this.revision;this.busy=true;this.el('account-change').disabled=true;
    try{await this.request('/v1/account/password','POST',{current_password:current,new_password:next});
      if(revision===this.revision)this.signedOut('Password changed. All sessions were signed out. Sign in with your new password.');
    }catch(error){if(revision!==this.revision)return;
      if(!error.status||error.status>=500||error.status===401){this.signedOut('The password change could not be confirmed. Try signing in with your new password; if it was not changed, use your previous password.');}
      else this.el('account-status').textContent=error.status===429?'Too many requests. Wait, then enter your passwords again.':'Password change was refused. Check your current password and enter the values again.';
    }finally{if(revision===this.revision){this.busy=false;this.el('account-change').disabled=false;}}
  }
}
window.AgentsAccountPasswordUI=AccountPasswordUI;
