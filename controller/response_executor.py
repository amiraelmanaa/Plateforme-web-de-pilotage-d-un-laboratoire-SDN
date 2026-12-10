"""Lot 8 - Application OS-Ken d'execution des actions de reponse (Belkis).

A lancer AVEC l'application de commutation existante :
    osken-manager simple_switch_13.py response_executor.py

Elle expose une petite API HTTP locale (127.0.0.1:8081 par defaut, variable
EXEC_API_PORT) utilisee uniquement par execution/executor.py, qui a deja verifie
la marque de validation du garde-fou. Chaque action devient des regles OpenFlow 1.3 :

  limiter_debit           meter OFPMF_KBPS + bande drop, regle prio 200 ip_src=S
                          (option ip_dst=D) -> meter -> output NORMAL
  acl_temporaire          regle prio 300 ip_src=S, ip_dst=D, aucune action (drop)
  quarantaine_temporisee  2 regles prio 400 ip_src=H et ip_dst=H, drop

Toutes les regles portent un cookie propre a l'action, un hard_timeout egal a la
duree validee (expiration garantie par le switch, meme si le controleur tombe) et
le drapeau SEND_FLOW_REM pour que l'expiration soit remontee et tracee.
Les priorites sont superieures a celles de simple_switch_13 (0 et 10)."""
import json
import os
import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3

PRIORITES = {"limiter_debit": 200, "acl_temporaire": 300, "quarantaine_temporisee": 400}
COOKIE_BASE = 0xA6E7 << 48
API_HOTE = os.environ.get("EXEC_API_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("EXEC_API_PORT", "8081"))


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class ResponseExecutor(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ResponseExecutor, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.actions = {}          # id_action -> etat
        self.par_cookie = {}       # cookie -> id_action
        self.par_xid = {}          # xid -> id_action (pour les erreurs OpenFlow)
        self.compteur = 0
        self.meter_suivant = 1
        if hasattr(hub, "WSGIServer"):
            self.serveur = hub.spawn(hub.WSGIServer((API_HOTE, API_PORT), self._wsgi).serve_forever)
        else:  # versions d'os-ken sans eventlet : serveur standard dans un thread
            import threading
            from wsgiref.simple_server import make_server
            srv = make_server(API_HOTE, API_PORT, self._wsgi)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.logger.info("ResponseExecutor : API sur http://%s:%d/agent", API_HOTE, API_PORT)

    # ------------------------------------------------------------ switches
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _etat(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif dp.id in self.datapaths:
            del self.datapaths[dp.id]

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_retire(self, ev):
        msg = ev.msg
        ida = self.par_cookie.get(msg.cookie)
        if ida is None:
            return
        a = self.actions[ida]
        a["regles_actives"] = max(0, a["regles_actives"] - 1)
        a["paquets"] += msg.packet_count
        a["octets"] += msg.byte_count
        ofp = msg.datapath.ofproto
        if a["regles_actives"] == 0 and a["statut"] == "applique":
            a["statut"] = "expire" if msg.reason == ofp.OFPRR_HARD_TIMEOUT else "annule"
            a["fin"] = _now()
            self._supprimer_meter(msg.datapath, a)
            self.logger.info("Action %s : %s (%d paquets)", ida, a["statut"], a["paquets"])

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _erreur(self, ev):
        ida = self.par_xid.get(ev.msg.xid)
        if ida and self.actions[ida]["statut"] in ("accepte", "applique"):
            a = self.actions[ida]
            a["statut"], a["fin"] = "echec", _now()
            a["erreur"] = "OpenFlow type=%s code=%s" % (ev.msg.type, ev.msg.code)
            self._retirer(ida)

    # ------------------------------------------------------------ OpenFlow
    def _envoyer(self, dp, msg, ida):
        dp.set_xid(msg)
        self.par_xid[msg.xid] = ida
        dp.send_msg(msg)

    def _regle(self, dp, ida, cookie, prio, match, inst, duree):
        p, ofp = dp.ofproto_parser, dp.ofproto
        mod = p.OFPFlowMod(datapath=dp, cookie=cookie, priority=prio, match=match, instructions=inst,
                           hard_timeout=int(duree), idle_timeout=0, flags=ofp.OFPFF_SEND_FLOW_REM)
        self._envoyer(dp, mod, ida)

    def _supprimer_meter(self, dp, a):
        if a.get("meter_id"):
            p, ofp = dp.ofproto_parser, dp.ofproto
            dp.send_msg(p.OFPMeterMod(dp, command=ofp.OFPMC_DELETE, flags=0, meter_id=a["meter_id"], bands=[]))
            a["meter_id_libere"], a["meter_id"] = a["meter_id"], None

    def appliquer(self, req):
        for champ in ("id_action", "action", "dpid", "source", "duree_s"):
            if req.get(champ) in (None, ""):
                return 400, {"erreur": "champ manquant : %s" % champ}
        action = req["action"]
        if action not in PRIORITES:
            return 400, {"erreur": "action non executable : %s" % action}
        ida = str(req["id_action"])
        if ida in self.actions:
            return 409, {"erreur": "id_action deja utilise", "action": self.actions[ida]}
        dp = self.datapaths.get(int(req["dpid"]))
        self.compteur += 1
        cookie = COOKIE_BASE | self.compteur
        a = {"id_action": ida, "id_decision": req.get("id_decision"), "action": action, "dpid": int(req["dpid"]),
             "source": req["source"], "destination": req.get("destination"), "duree_s": int(req["duree_s"]),
             "debit_kbps": req.get("debit_kbps"), "cookie": hex(cookie), "statut": "accepte", "debut": _now(),
             "fin": None, "regles_actives": 0, "paquets": 0, "octets": 0, "meter_id": None}
        self.actions[ida] = a
        if dp is None:
            a["statut"], a["fin"], a["erreur"] = "echec", _now(), "switch %s non connecte" % req["dpid"]
            return 503, a
        p, ofp = dp.ofproto_parser, dp.ofproto
        prio, duree, src, dst = PRIORITES[action], a["duree_s"], a["source"], a["destination"]
        try:
            if action == "limiter_debit":
                debit = int(req.get("debit_kbps") or 1000)
                mid = self.meter_suivant
                self.meter_suivant += 1
                bande = p.OFPMeterBandDrop(rate=debit, burst_size=max(debit // 10, 10))
                self._envoyer(dp, p.OFPMeterMod(dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_KBPS,
                                                meter_id=mid, bands=[bande]), ida)
                a["meter_id"] = mid
                champs = {"eth_type": 0x0800, "ipv4_src": src}
                if dst:
                    champs["ipv4_dst"] = dst
                inst = [p.OFPInstructionMeter(mid, ofp.OFPIT_METER),
                        p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [p.OFPActionOutput(ofp.OFPP_NORMAL)])]
                matches = [(p.OFPMatch(**champs), inst)]
            elif action == "acl_temporaire":
                if not dst:
                    a["statut"], a["erreur"] = "echec", "destination requise pour une ACL"
                    return 400, a
                matches = [(p.OFPMatch(eth_type=0x0800, ipv4_src=src, ipv4_dst=dst), [])]
            else:
                matches = [(p.OFPMatch(eth_type=0x0800, ipv4_src=src), []),
                           (p.OFPMatch(eth_type=0x0800, ipv4_dst=src), [])]
            for m, inst in matches:
                self._regle(dp, ida, cookie, prio, m, inst, duree)
                a["regles_actives"] += 1
            dp.send_msg(p.OFPBarrierRequest(dp))
            self.par_cookie[cookie] = ida
            a["statut"] = "applique"
            self.logger.info("Action %s appliquee : %s %s->%s %ss sur dpid %s", ida, action, src, dst, duree, dp.id)
            return 201, a
        except Exception as e:  # noqa: BLE001
            a["statut"], a["fin"], a["erreur"] = "echec", _now(), str(e)
            return 500, a

    def _retirer(self, ida):
        a = self.actions[ida]
        dp = self.datapaths.get(a["dpid"])
        if dp is None:
            return
        p, ofp = dp.ofproto_parser, dp.ofproto
        mod = p.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE, cookie=int(a["cookie"], 16),
                           cookie_mask=0xFFFFFFFFFFFFFFFF, table_id=ofp.OFPTT_ALL,
                           out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY, match=p.OFPMatch())
        dp.send_msg(mod)
        self._supprimer_meter(dp, a)

    def annuler(self, ida):
        a = self.actions.get(ida)
        if a is None:
            return 404, {"erreur": "action inconnue"}
        if a["statut"] != "applique":
            return 409, a
        a["statut"], a["fin"] = "annule", _now()
        self._retirer(ida)
        return 200, a

    # ------------------------------------------------------------ HTTP
    def _wsgi(self, environ, start_response):
        methode, chemin = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "").rstrip("/")
        try:
            if chemin == "/agent/health" and methode == "GET":
                code, corps = 200, {"statut": "ok", "switches": sorted(self.datapaths)}
            elif chemin == "/agent/actions" and methode == "GET":
                code, corps = 200, list(self.actions.values())
            elif chemin == "/agent/actions" and methode == "POST":
                n = int(environ.get("CONTENT_LENGTH") or 0)
                code, corps = self.appliquer(json.loads(environ["wsgi.input"].read(n) or b"{}"))
            elif chemin.startswith("/agent/actions/"):
                ida = chemin.rsplit("/", 1)[1]
                if methode == "GET":
                    code, corps = (200, self.actions[ida]) if ida in self.actions else (404, {"erreur": "inconnue"})
                elif methode == "DELETE":
                    code, corps = self.annuler(ida)
                else:
                    code, corps = 405, {"erreur": "methode non autorisee"}
            else:
                code, corps = 404, {"erreur": "route inconnue"}
        except Exception as e:  # noqa: BLE001
            code, corps = 400, {"erreur": str(e)}
        data = json.dumps(corps, ensure_ascii=False).encode()
        start_response("%d %s" % (code, "OK" if code < 400 else "ERREUR"),
                       [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
        return [data]
