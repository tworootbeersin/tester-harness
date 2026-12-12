  // ---------- Inbox ----------
  // What waits on an operator, live from the stream: held actions to approve
  // or deny, and the agent's questions and checkpoints to answer. Each is
  // settled with a key held here, with harness-signoff, or by a typed name.
  // Countdowns are display only: an unanswered request expires on the server,
  // which announces it.
  var PENDING = "/api/approvals?status=pending", OPEN_CHECKPOINTS = "/api/checkpoints?status=open";

  // The nav badge counts both, read through the store and refreshed by their
  // events.
  function inboxBadge(){
    Promise.all([store.get(PENDING), store.get(OPEN_CHECKPOINTS)]).then(function(r){
      var n=(r[0].items||[]).length+(r[1].items||[]).length, b=$("inboxBadge");
      b.textContent=n; b.hidden=!n;
    }, function(){});
  }
  bus.on("*", function(ev){ if(/^(approval|checkpoint)_/.test(ev.type||"")) inboxBadge(); });

  function countdown(iso){
    var s=Math.round((new Date(iso).getTime()-Date.now())/1000);
    if(s<=0) return "expiring";
    return (s>=60?Math.floor(s/60)+"m ":"")+(s%60)+"s left";
  }
  // A deviation is a call the signed RoE did not anticipate; it says so.
  function deviationHTML(a){
    if(!a.deviation) return "";
    return '<div class="k">Deviation</div><div class="v"><span class="chip planned">'+esc(a.deviation)+' deviation</span> '+
      '<span class="t-dim">the signed RoE did not anticipate this; approving it counts against the deviation budget</span></div>';
  }
  // A request the RoE makes strict needs more than one typed name: a quorum of
  // distinct operators, or signed decisions only, never by the RoE's signer
  // nor by the operator whose own action is held.
  function strictHTML(a){
    var out="";
    if(a.required_approvals>1) out+='<div class="k">Quorum</div><div class="v"><span class="chip ask">'+esc(a.approvals||0)+' of '+esc(a.required_approvals)+'</span> '+
      '<span class="t-dim">distinct operators must approve; any denial denies it</span></div>';
    if(a.excluded_operator_id) out+='<div class="k">Separation of duties</div><div class="v"><span class="t-dim">decisions must be signed, and not by the operator who signed the RoE</span></div>';
    if(a.requested_by_operator_id && strict(a)) out+='<div class="k">Sent by an operator</div><div class="v"><span class="t-dim">the operator who sent it may not decide it</span></div>';
    return out;
  }
  function strict(a){ return a.required_approvals>1 || !!a.excluded_operator_id; }
  // An agent's alert-destination change carries only the masked URL and its
  // digest. The full URL is read from the target it names, which only
  // operators can see, and inserted as text.
  function destID(a){ var g=a.args||{}; return a.tool_name==="alert_webhooks" ? String(g.webhook_id||g.id||"") : ""; }
  function destHTML(a){
    var id=destID(a);
    return id?'<div class="k">Destination</div><div class="v mono" data-dest="'+esc(id)+'">…</div>':"";
  }
  function approvalBlock(a){
    var id=esc(a.id);
    return '<div>'+panel('#'+id+' <span class="mono">'+esc(a.tool_name)+'</span>',
      (a.deviation?'<span class="chip planned">deviation</span> ':'')+
      (a.required_approvals>1?'<span class="chip ask">'+esc(a.approvals||0)+' of '+esc(a.required_approvals)+'</span> ':'')+
      '<span class="chip ask">'+esc(a.rule||"approval")+'</span> <span class="t-dim" data-expires="'+esc(a.expires_at)+'">'+esc(countdown(a.expires_at))+'</span>',
      '<div class="kv">'+
        '<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(a.engagement_id)+'">#'+esc(a.engagement_id)+'</a>'+
          (a.roe_id?' <span class="t-dim">under RoE #'+esc(a.roe_id)+'</span>':' <span class="t-faint">no RoE in force</span>')+'</div>'+
        '<div class="k">Why it is held</div><div class="v">'+esc(a.reason||"—")+'</div>'+destHTML(a)+deviationHTML(a)+strictHTML(a)+
        '<div class="k">Arguments</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(a.args||{}, null, 2))+'</pre></div>'+
        '<div class="k">Requested</div><div class="v">'+esc(fmtDate(a.requested_at))+'</div>'+
      '</div>'+
      '<div class="form"><label class="hint"><input type="radio" name="dec-'+id+'" value="approve"/> approve</label>'+
        '<label class="hint"><input type="radio" name="dec-'+id+'" value="deny" checked/> deny</label></div>'+
      signForm("approval-"+a.id, "Decide #"+a.id, "note for the agent (optional)"))+'</div>';
  }
  function checkpointBlock(c){
    var id=esc(c.id), opts=c.options||[];
    return '<div>'+panel(esc(c.title)+' <span class="t-dim">· '+esc(c.kind)+' #'+id+'</span>',
      (c.blocking?'<span class="chip scope">holds the engagement</span> ':'')+'<span class="t-dim">'+esc(fmtDate(c.created_at))+'</span>',
      '<div class="kv">'+
        '<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(c.engagement_id)+'">#'+esc(c.engagement_id)+'</a></div>'+
        '<div class="k">Question</div><div class="v" style="white-space:pre-wrap">'+esc(c.question)+'</div>'+
        (c.context?'<div class="k">Where it stands</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(c.context, null, 2))+'</pre></div>':'')+
      '</div>'+
      '<div class="form" style="flex-direction:column; align-items:stretch">'+
        (opts.length?'<div>'+opts.map(function(o){
          return '<label class="hint" style="margin-right:12px"><input type="radio" name="cp-'+id+'" value="'+esc(o)+'"/> '+esc(o)+'</label>';
        }).join("")+'</div>':'')+
        '<textarea class="f" data-answer="'+id+'" rows="3" placeholder="your answer: the agent acts on exactly this"></textarea>'+
      '</div>'+
      signForm("checkpoint-"+c.id, "Answer #"+c.id, "attestation (optional)"))+'</div>';
  }

  function viewInbox(){
    var m=current();
    setCrumb("<b>Inbox</b>");
    view().innerHTML='<div class="hint" style="padding:0 2px 10px">What waits on an operator. Approving a held action runs it at once; denying refuses it. An answer goes to the agent as written. Unanswered requests expire.</div>'+
      '<div id="inboxCheckpoints"></div><div id="inboxList"><div class="panel"><div class="empty">Loading…</div></div></div>';
    function approve(id){ var r=document.querySelector('input[name="dec-'+id+'"]:checked'); return !!r && r.value==="approve"; }
    function choice(id){ var r=document.querySelector('input[name="cp-'+id+'"]:checked'); return r?r.value:""; }
    function answer(id){ var t=document.querySelector('[data-answer="'+id+'"]'); return t?t.value.trim():""; }
    function wireApproval(a){
      wireSignForm("approval-"+a.id, {
        prepare:"/api/approvals/"+a.id+"/decision/prepare",
        submit:"/api/approvals/"+a.id+"/decision",
        optional:true,
        signedOnly:strict(a),
        check:function(){ return true; },
        confirm:function(){
          if(!approve(a.id)) return "Deny #"+a.id+" ("+a.tool_name+")? The agent is refused.";
          return "Approve #"+a.id+" ("+a.tool_name+")? "+(a.required_approvals>1?"Your approval counts toward the quorum; the call runs once it is met.":"The held call runs at once.");
        },
        body:function(op, kid, note){ return { operator:op, key_id:kid, approved:approve(a.id), note:note }; },
        attest:function(by, note){ return { approved:approve(a.id), decided_by:by, note:note }; },
        done:function(r){
          toast("#"+a.id+" "+r.status, r.status==="pending"&&r.required_approvals>1?(r.approvals+" of "+r.required_approvals+" approvals"):(r.assurance||""), "info");
          load();
        }
      });
    }
    function wireCheckpoint(c){
      var url="/api/checkpoints/"+c.id+"/answer";
      wireSignForm("checkpoint-"+c.id, {
        prepare:url+"/prepare",
        optional:true,
        check:function(){
          if(answer(c.id)||choice(c.id)) return true;
          toast("No answer","write an answer or pick an option","med"); return false;
        },
        confirm:function(){ return "Answer \""+c.title+"\"?"+(c.blocking?" The engagement is released once it is answered.":""); },
        body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att, answer:answer(c.id), choice:choice(c.id) }; },
        attest:function(by){ return { answered_by:by }; },
        post:function(b){
          var body={ answer:answer(c.id), choice:choice(c.id) };
          if(b.envelope) body.envelope=b.envelope; else body.answered_by=b.answered_by;
          return send("POST", url, body);
        },
        done:function(){ toast("Answered #"+c.id, c.blocking?"the engagement is released":"", "info"); load(); }
      });
    }
    // wire binds each block's form once; a block that was rebuilt is bound again.
    function wire(prefix, items, fn){
      items.forEach(function(it){
        var box=document.querySelector('[data-sign="'+prefix+it.id+'"]');
        if(box && !box.hasAttribute("data-wired")) fn(it);
      });
    }
    function fillDest(){
      if(!document.querySelector("[data-dest]")) return;
      m.get("/api/alerts").then(function(d){
        if(!m.alive()) return;
        var by={}; (d.items||[]).forEach(function(h){ by[h.id]=h; });
        Array.prototype.forEach.call(document.querySelectorAll("[data-dest]"), function(el){
          var h=by[el.getAttribute("data-dest")];
          el.textContent=h?h.url+(h.enabled?"":"  (disabled)"):"no such target";
        });
      }, function(){});
    }
    function load(){
      Promise.all([m.get(OPEN_CHECKPOINTS), m.get(PENDING)]).then(function(r){
        var cps=r[0].items||[], aps=r[1].items||[];
        var cpList=$("inboxCheckpoints"), apList=$("inboxList");
        if(cps.length){ keyedRows(cpList, cps, function(c){ return c.id; }, checkpointBlock); wire("checkpoint-", cps, wireCheckpoint); }
        else cpList.innerHTML="";
        if(aps.length){ keyedRows(apList, aps, function(a){ return a.id; }, approvalBlock); wire("approval-", aps, wireApproval); fillDest(); }
        else apList.innerHTML=cps.length?"":panel('Nothing waiting','','<div class="empty">No held actions or questions are waiting for an operator.</div>');
      }).catch(fail);
    }
    var later=null;
    m.on("*", function(ev){
      if(!/^(approval|checkpoint)_/.test(ev.type||"")) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()) load(); }, 200);
    });
    var tick=setInterval(function(){
      if(!m.alive()){ clearInterval(tick); return; }
      Array.prototype.forEach.call(document.querySelectorAll("[data-expires]"), function(el){ el.textContent=countdown(el.getAttribute("data-expires")); });
    }, 1000);
    load();
  }
