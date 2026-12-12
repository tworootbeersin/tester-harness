  // ---------- Coverage (ATT&CK matrix) ----------
  function viewCoverage(id){
    setCrumb("<b>Coverage</b>");
    if(!id){
      view().innerHTML='<div class="toolbar">Engagement <select id="covEng"><option value="">select…</option></select></div>'+panel('ATT&CK coverage','','<div class="empty">Pick an engagement to see its ATT&CK coverage matrix — which techniques were attempted and whether your sensors detected them.</div>');
      api("/api/engagements?limit=100").then(function(d){ (d.items||[]).forEach(function(e){ var o=document.createElement("option"); o.value=e.id; o.textContent="#"+e.id+" "+(e.name||""); $("covEng").appendChild(o); }); }).catch(function(){});
      $("covEng").onchange=function(){ if(this.value) go("/coverage/"+this.value); };
      return;
    }
    setCrumb('<a data-go="/coverage">Coverage</a> / <b>#'+esc(id)+'</b>'); loading();
    api("/api/engagements/"+id+"/coverage").then(function(g){
      var cells=g.cells||[], tactics=g.tactics||[], s=g.summary||{};
      var byTactic={}; cells.forEach(function(c){ (byTactic[c.tactic]=byTactic[c.tactic]||[]).push(c); });
      var cols = (tactics.length?tactics:Object.keys(byTactic).map(function(t){return {shortname:t,name:t};})).filter(function(t){ return (byTactic[t.shortname]||[]).length>0; }).map(function(t){
        var list=byTactic[t.shortname]||[];
        return '<div class="tcol"><h4>'+esc(t.name||t.shortname)+'<span>'+list.length+'</span></h4>'+ list.map(function(c){ return '<div class="cell '+esc(c.state)+'" title="'+esc(c.technique_name||"")+' ('+esc(c.state)+')">'+esc(c.attck_technique_id)+'</div>'; }).join("")+'</div>';
      }).join("");
      var det=int(s.detected), missed=int(s.missed), part=int(s.partial), size=int(s.campaign_size)||cells.length;
      var other=Math.max(0,size-det-missed-part);
      var ratio = size? '<div class="ratio">'+
        bar(det,size,"var(--ok)")+bar(part,size,"var(--warn)")+bar(missed,size,"var(--danger)")+bar(other,size,"var(--surface-3)")+'</div>' : '';
      view().innerHTML=panel('ATT&CK coverage — engagement #'+esc(id),'<span>'+size+' techniques</span>',
        '<div class="cov-top">'+
          covStat(size,"In campaign","")+covStat(det,"Detected","var(--ok)")+covStat(part,"Partial","var(--warn)")+covStat(missed,"Missed","var(--danger)")+
        '</div>'+ratio+
        '<div class="legend"><span><i class="sw" style="background:var(--ok)"></i>detected</span><span><i class="sw" style="background:var(--warn)"></i>partial</span><span><i class="sw" style="background:var(--danger)"></i>missed</span><span><i class="sw" style="background:var(--surface-3)"></i>not attempted</span></div>'+
        (cells.length?'<div class="matrix">'+cols+'</div>':'<div class="empty">No techniques in this engagement\'s campaign yet. Record attempts or findings tagged with ATT&CK techniques and they appear here.</div>'));
    }).catch(fail);
  }
  function bar(v,total,color){ var pct=total?(100*v/total):0; return pct>0?'<i style="width:'+pct.toFixed(1)+'%;background:'+color+'"></i>':''; }
  function covStat(v,label,color){ return '<div class="stat"><div class="k">'+esc(label)+'</div><div class="v"'+(color?' style="color:'+color+'"':'')+'>'+v+'</div></div>'; }

