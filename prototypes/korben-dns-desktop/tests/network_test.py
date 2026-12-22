#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('network',Path(__file__).resolve().parents[1]/'helpers/network.py');network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
class NetworkTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name);self.dns={'eth0':['192.168.1.1']};self.domains={'eth0':['lan']};self.defaults={'eth0':['yes']};self.writes=[]
  self.pin=patch.object(network,'RESOLVED_PIN',self.state/'resolved.conf');self.pin.start()
 def tearDown(self):self.pin.stop();self.tmp.cleanup()
 def test_stop_restores_dns_snapshot_and_persistent_policy(self):
  sysctl=self.state/'ip_unprivileged_port_start';sysctl.write_text('1024\n')
  with self.ctx(),patch.object(network,'UNPRIVILEGED_PORT_START',sysctl):
   network.activate(self.state)
   assert self.dns['eth0']==network.LOCAL
   receipt=network.stop(self.state)
   assert receipt=={'stopped':True,'dns_kept':False,'restored':True}
   assert self.dns['eth0']==['192.168.1.1']
   assert not (self.state/'network.json').exists()
   assert not network.RESOLVED_PIN.exists()
 def test_stop_restores_dns_when_unprivileged_port_start_exposes_port_53(self):
  assert network.parse_unprivileged_port_start('0\n')==0
  assert network.parse_unprivileged_port_start('53\n')==53
  assert network.parse_unprivileged_port_start('-1') is None
  assert network.parse_unprivileged_port_start('invalid') is None
  for raw in ('0\n','53\n'):
   sysctl=self.state/'ip_unprivileged_port_start';sysctl.write_text(raw)
   with self.ctx(),patch.object(network,'UNPRIVILEGED_PORT_START',sysctl):
    network.activate(self.state)
    assert self.dns['eth0']==network.LOCAL
    receipt=network.stop(self.state)
    assert receipt['stopped'] is True and receipt['dns_kept'] is False and receipt['restored'] is True
    assert self.dns['eth0']==['192.168.1.1']
    assert not (self.state/'network.json').exists()
    assert not network.RESOLVED_PIN.exists()
 def test_explicit_recovery_preserves_an_administrator_edited_policy(self):
  network.RESOLVED_PIN.write_text('administrator choice')
  with self.ctx():
   network.activate(self.state);network.restore(self.state)
  assert network.RESOLVED_PIN.read_text()=='administrator choice'
 def fake_run(self,*args,**kw):
  if args[:3]==('systemctl','is-active','systemd-resolved'):return 'active'
  if args[0]=='resolvectl':
   _,kind,name,*values=args;self.writes.append(args);{'dns':self.dns,'domain':self.domains,'default-route':self.defaults}[kind][name]=[v for v in values if v];return ''
  return ''
 def ctx(self):
  from contextlib import ExitStack
  c=ExitStack();c.enter_context(patch.object(network,'run',self.fake_run));c.enter_context(patch.object(network,'links',lambda:[{'ifname':name} for name in self.dns]));c.enter_context(patch.object(network,'link_values',lambda key,**kwargs:{'dns':self.dns,'domain':self.domains,'default-route':self.defaults}[key]));c.enter_context(patch.object(network.shutil,'which',lambda k:'/usr/bin/resolvectl' if k=='resolvectl' else None));return c
 def test_resolved_rechecks_writes_and_resumes_after_partial_failure(self):
  with self.ctx():
   network.activate(self.state)
   def lost_domain(*args,**kwargs):
    if args[:2]==('resolvectl','domain'):return ''
    return self.fake_run(*args,**kwargs)
   with patch.object(network,'run',lost_domain):
    self.assertRaises(RuntimeError,network.restore,self.state)
   assert (self.state/'network.json').exists() and self.dns['eth0']==['192.168.1.1']
   assert network.RESOLVED_PIN.read_text()==network.RESOLVED_POLICY
   self.dns['eth0']=['10.0.0.5']
   network.restore(self.state)
   assert self.domains['eth0']==['lan'] and self.dns['eth0']==['10.0.0.5']
   assert not (self.state/'network.json').exists()
   assert not network.RESOLVED_PIN.exists()
 def test_incomplete_resolved_reads_cannot_confirm_a_route_or_start_a_write(self):
  def incomplete(*args,**kwargs):
   if args[0]=='systemctl':return 'active'
   if args==('resolvectl','domain') and kwargs.get('check',True):raise RuntimeError('no reply')
   return 'Global: 192.0.2.1'
  with patch.object(network.shutil,'which',lambda name:name=='resolvectl'),patch.object(network,'run',incomplete):
   self.assertRaises(RuntimeError,network.servers)
   self.assertRaises(RuntimeError,network.activate,self.state)
   assert not network.RESOLVED_PIN.exists() and not (self.state/'network.json').exists()
 def test_explicit_recovery_removes_an_orphaned_owned_policy(self):
  network.RESOLVED_PIN.write_text(network.RESOLVED_POLICY)
  network.restore(self.state)
  assert not network.RESOLVED_PIN.exists()
 def test_unknown_provider_keeps_the_recovery_file(self):
  with self.ctx():
   snapshot=self.state/'network.json';snapshot.write_text('{"provider":"unknown"}')
   self.assertRaises(RuntimeError,network.restore,self.state)
   assert snapshot.exists()
 def test_restores_dns_domains_and_default_route(self):
  with self.ctx():
   network.activate(self.state);assert self.dns['eth0']==network.LOCAL
   network.restore(self.state);assert self.dns['eth0']==['192.168.1.1'];assert self.domains['eth0']==['lan'];assert self.defaults['eth0']==['yes']
 def test_merged_dhcp_dns_on_older_resolved_uses_global_override_and_restores(self):
  restarts=[]
  def merged_run(*args,**kw):
   if args[:3]==('systemctl','is-active','systemd-resolved'):return 'active'
   if args==('systemctl','restart','systemd-resolved'):
    restarts.append(args)
    if network.RESOLVED_PIN.exists():
     self.dns['global']=list(network.LOCAL);self.domains['global']=['~.']
    else:
     self.dns.pop('global',None);self.domains.pop('global',None)
    return ''
   if args[:2]==('resolvectl','revert'):
    self.dns[args[2]]=['192.168.1.1'];return ''
   if args[:2]==('resolvectl','dns'):
    # Emulate systemd 249 + systemd-networkd DHCP appending the DHCP server.
    self.dns[args[2]]=list(args[3:])+['192.168.1.1'];return ''
   return self.fake_run(*args,**kw)
  with self.ctx(),patch.object(network,'links',lambda:[{'ifname':'eth0'}]),patch.object(network,'run',merged_run):
   network.activate(self.state)
   assert self.dns['global']==network.LOCAL and self.domains['global']==['~.']
   assert self.defaults['eth0']==['no']
   assert network.route_info()['local_default'] is True
   assert len(restarts)==1
   # Periodic pass stays idempotent without restarting resolved again.
   network.activate(self.state)
   assert len(restarts)==1
   network.restore(self.state)
   assert self.defaults['eth0']==['yes']
   assert 'global' not in self.dns
   assert not network.RESOLVED_PIN.exists()
 def test_repeated_activation_preserves_original_and_avoids_rewrites(self):
  with self.ctx():
   network.activate(self.state);n=len(self.writes);network.activate(self.state);assert len(self.writes)==n
   assert json.loads((self.state/'network.json').read_text())['records'][0]['dns']==['192.168.1.1']
 def test_new_interface_and_external_changes_survive_restore(self):
  with self.ctx():
   network.activate(self.state);self.dns['eth1']=['10.0.0.1'];self.domains['eth1']=['private'];self.defaults['eth1']=['no'];network.activate(self.state)
   self.dns['eth0']=['192.168.1.99'];network.restore(self.state)
   assert self.dns['eth0']==['192.168.1.99'];assert self.dns['eth1']==['10.0.0.1'];assert self.domains['eth1']==['private'];assert self.defaults['eth1']==['no']
 def test_restart_captures_new_network_dns_before_reapplying(self):
  with self.ctx():
   network.activate(self.state);self.dns['eth0']=['192.168.3.1'];network.activate(self.state);network.restore(self.state);assert self.dns['eth0']==['192.168.3.1']
 def test_disappeared_adapter_does_not_break_restore(self):
  with self.ctx():
   network.activate(self.state);self.dns.clear();network.restore(self.state);assert not (self.state/'network.json').exists()
 def test_firewall_undo_also_runs_without_dns_snapshot(self):
  (self.state/'firewall.json').write_text(json.dumps([['ufw','--force','delete','own-rule']]))
  with patch.object(network,'run') as run:
   network.restore(self.state);run.assert_called_once_with('ufw','--force','delete','own-rule',check=False)
 def test_search_domains_stay_usable_while_routing_everything_locally(self):
  with self.ctx():
   network.activate(self.state);assert self.domains['eth0']==['lan','~.']
   network.restore(self.state);assert self.domains['eth0']==['lan']
 def test_periodic_pass_does_not_rewrite_an_unchanged_snapshot(self):
  with self.ctx():
   network.activate(self.state)
   with patch.object(network,'save') as save:
    for _ in range(3):network.activate(self.state)
    save.assert_not_called()
 def test_file_provider_left_alone_after_an_external_rewrite(self):
  resolv=self.state/'resolv.conf';resolv.write_text('nameserver 192.168.1.1\n')
  with patch.object(network,'RESOLV',resolv),patch.object(network.shutil,'which',lambda k:None):
   network.activate(self.state);assert '127.0.0.1' in resolv.read_text()
   resolv.write_text('nameserver 192.168.7.1\n');assert network.activate(self.state)=={'applied':False}
   network.restore(self.state);assert resolv.read_text()=='nameserver 192.168.7.1\n'
class NetworkManagerTests(unittest.TestCase):
 UUID='0f6e2b8a-3c1d-4e5f-8a9b-0c1d2e3f4a5b'
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name);self.device={'eth0':self.UUID}
  self.profiles={self.UUID:{'ipv4.dns':'','ipv4.ignore-auto-dns':'no','ipv6.method':'disabled'}};self.modifications=0;self.running=True
  self.pin=patch.object(network,'RESOLVED_PIN',self.state/'resolved.conf');self.pin.start()
 def tearDown(self):self.pin.stop();self.tmp.cleanup()
 def fake_run(self,*args,**kw):
  if args[:4]==('nmcli','-t','-f','RUNNING'):return 'running' if self.running else ''
  if args[0]=='nmcli' and not self.running:
   if kw.get('check',True):raise RuntimeError('NetworkManager is not running')
   return ''
  if args[:2]==('systemctl','is-active'):return 'active'
  if args[:3]==('nmcli','-g','GENERAL.CON-UUID'):return self.device[args[-1]]
  if args[:3]==('nmcli','-g','UUID'):return '\n'.join(self.profiles)
  if args[:4]==('nmcli','--escape','no','--get-values'):return self.profiles[args[-1]][args[4]]
  if args[:3]==('nmcli','connection','modify'):
   self.modifications+=1;values=args[4:];self.profiles[args[3]].update(dict(zip(values[::2],values[1::2])));return ''
  return ''
 def ctx(self):
  from contextlib import ExitStack
  c=ExitStack();c.enter_context(patch.object(network,'run',self.fake_run));c.enter_context(patch.object(network,'links',lambda:[{'ifname':name} for name in self.device]));c.enter_context(patch.object(network.shutil,'which',lambda k:'/usr/bin/nmcli' if k=='nmcli' else None));return c
 def test_a_dns_changed_after_activation_is_never_overwritten_automatically(self):
  with self.ctx():
   network.activate(self.state);assert self.profiles[self.UUID]['ipv4.dns']=='127.0.0.1'
   self.profiles[self.UUID].update({'ipv4.dns':'9.9.9.9','ipv4.ignore-auto-dns':'yes'});n=self.modifications
   assert network.activate(self.state)['kept_changes']==1;assert self.profiles[self.UUID]['ipv4.dns']=='9.9.9.9';assert self.modifications==n
   network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']=='9.9.9.9';assert not (self.state/'network.json').exists()
   network.activate(self.state);assert self.profiles[self.UUID]['ipv4.dns']=='127.0.0.1'
   network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']=='9.9.9.9'
 def test_missing_nmcli_does_not_consume_the_snapshot(self):
  with self.ctx():
   network.activate(self.state)
   with patch.object(network.shutil,'which',lambda name:None):
    self.assertRaises(RuntimeError,network.restore,self.state)
   assert (self.state/'network.json').exists()
   network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_empty_profile_listing_preserves_recovery(self):
  with self.ctx():
   network.activate(self.state)
   with patch.dict(self.profiles,{},clear=True):self.assertRaises(RuntimeError,network.restore,self.state)
   assert (self.state/'network.json').exists()
   network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_reapply_is_retried_after_a_saved_profile_and_never_targets_another_profile(self):
  with self.ctx():
   network.activate(self.state)
   def interrupted(*args,**kwargs):
    if args[:3]==('nmcli','device','reapply'):raise RuntimeError('interrupted')
    return self.fake_run(*args,**kwargs)
   with patch.object(network,'run',interrupted):self.assertRaises(RuntimeError,network.restore,self.state)
   assert self.profiles[self.UUID]['ipv4.dns']=='' and (self.state/'network.json').exists()
   self.device={'eth0':'other-uuid','eth1':self.UUID}
   with patch.object(network,'run',wraps=self.fake_run) as calls:
    network.restore(self.state)
    reapplied=[call.args[-1] for call in calls.call_args_list if call.args[:3]==('nmcli','device','reapply')]
    assert reapplied==['eth1'] and not (self.state/'network.json').exists()
 def test_nmcli_success_without_a_change_is_not_confirmed(self):
  with self.ctx():
   network.activate(self.state)
   def no_write(*args,**kwargs):
    if args[:3]==('nmcli','connection','modify'):return ''
    return self.fake_run(*args,**kwargs)
   with patch.object(network,'run',no_write):self.assertRaises(RuntimeError,network.restore,self.state)
   assert (self.state/'network.json').exists()
   network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_a_newly_joined_network_is_switched_and_restored(self):
  with self.ctx():
   network.activate(self.state);other='1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d'
   self.profiles[other]={'ipv4.dns':'192.168.8.1','ipv4.ignore-auto-dns':'no','ipv6.method':'disabled'};self.device['eth0']=other
   network.activate(self.state);assert self.profiles[other]['ipv4.dns']=='127.0.0.1'
   network.restore(self.state);assert self.profiles[other]['ipv4.dns']=='192.168.8.1';assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_a_network_manager_restart_neither_moves_nor_loses_the_snapshot(self):
  views={'dns':{'eth0':['127.0.0.1']},'domain':{'eth0':['lan']},'default-route':{'eth0':['yes']}}
  with self.ctx(),patch.object(network.shutil,'which',lambda k:'/usr/bin/'+k if k in('nmcli','resolvectl') else None),patch.object(network,'link_values',lambda k:views[k]):
   network.activate(self.state);self.running=False
   assert network.activate(self.state)=={'applied':False};assert json.loads((self.state/'network.json').read_text())['provider']=='nm'
   self.assertRaises(RuntimeError,network.restore,self.state);assert (self.state/'network.json').exists()
   self.running=True;network.activate(self.state);network.restore(self.state);assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_restore_keeps_the_settings_that_go_with_a_dns_chosen_since(self):
  with self.ctx():
   network.activate(self.state);self.profiles[self.UUID]['ipv4.dns']='9.9.9.9'
   network.restore(self.state);assert self.profiles[self.UUID]=={'ipv4.dns':'9.9.9.9','ipv4.ignore-auto-dns':'yes','ipv6.method':'disabled'}
 def test_a_resolvconf_snapshot_is_not_taken_over_when_network_manager_starts(self):
  (self.state/'network.json').write_text('{"provider":"resolvconf","records":[]}')
  with self.ctx():network.activate(self.state)
  assert json.loads((self.state/'network.json').read_text())['provider']=='resolvconf';assert self.profiles[self.UUID]['ipv4.dns']==''
 def test_unmanaged_network_manager_links_fall_back_to_systemd_resolved(self):
  dns={'ens160':['172.16.214.2','1.1.1.1']};domains={'ens160':[]};defaults={'ens160':['yes']}
  self.device={'ens160':''}
  def run_hybrid(*args,**kw):
   if args[0]=='resolvectl':
    _,kind,name,*values=args;{'dns':dns,'domain':domains,'default-route':defaults}[kind][name]=[v for v in values if v];return ''
   return self.fake_run(*args,**kw)
  with self.ctx(),patch.object(network,'run',run_hybrid),patch.object(network.shutil,'which',lambda k:'/usr/bin/'+k if k in('nmcli','resolvectl') else None),patch.object(network,'link_values',lambda k,**kw:{'dns':dns,'domain':domains,'default-route':defaults}[k]):
   receipt=network.activate(self.state)
   assert receipt=={'applied':True,'changed':True}
   assert json.loads((self.state/'network.json').read_text())['provider']=='resolved'
   assert dns['ens160']==network.LOCAL
   stop_receipt=network.stop(self.state)
   assert stop_receipt['restored'] is True and stop_receipt['dns_kept'] is False
   assert dns['ens160']==['172.16.214.2','1.1.1.1']
   assert not (self.state/'network.json').exists()
class WireGuardRouteTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name);self.resolv=self.state/'resolv.conf'
 def tearDown(self):self.tmp.cleanup()
 def test_wireguard_mixed_resolv_conf_reports_conflict_under_network_manager(self):
  self.resolv.write_text('nameserver 10.10.0.1\nnameserver 127.0.0.1\nnameserver fd00::53\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wg-pro','flags':['POINTOPOINT','NOARP','UP'],'linkinfo':{'info_kind':'wireguard'}}])
   if args[:4]==('nmcli','-t','-f','RUNNING'):return 'running'
   if args[:4]==('nmcli','-t','-f','TYPE,DEVICE'):return 'wireguard:wg-pro\n802-3-ethernet:eth0'
   if args[:4]==('nmcli','-t','-f','IP4.DNS,IP6.DNS'):return 'IP4.DNS[1]:10.10.0.1\nIP6.DNS[1]:fd00\\:\\:53'
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',()),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:'/usr/bin/nmcli' if k=='nmcli' else None):
   route=network.route_info()
  assert route=={'local_default':False,'tailscale_override':False,'wireguard_override':True,'wireguard_conflict':True,'default_servers':['10.10.0.1','127.0.0.1','fd00::53']}
 def test_wireguard_exclusive_resolv_conf_reports_override_without_conflict(self):
  self.resolv.write_text('nameserver 10.10.0.1\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wg0','flags':['UP'],'linkinfo':{'info_kind':'wireguard'}}])
   if args[:4]==('nmcli','-t','-f','RUNNING'):return 'running'
   if args[:4]==('nmcli','-t','-f','TYPE,DEVICE'):return 'wireguard:wg0'
   if args[:4]==('nmcli','-t','-f','IP4.DNS,IP6.DNS'):return 'IP4.DNS[1]:10.10.0.1'
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',()),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:'/usr/bin/nmcli' if k=='nmcli' else None):
   route=network.route_info()
  assert route['wireguard_override'] is True and route['wireguard_conflict'] is False and route['local_default'] is False
 def test_wireguard_without_dns_does_not_trigger_false_positive(self):
  self.resolv.write_text('nameserver 192.168.1.1\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wg0','flags':['UP'],'linkinfo':{'info_kind':'wireguard'}}])
   if args[:4]==('nmcli','-t','-f','RUNNING'):return 'running'
   if args[:4]==('nmcli','-t','-f','TYPE,DEVICE'):return 'wireguard:wg0'
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',()),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:'/usr/bin/nmcli' if k=='nmcli' else None):
   route=network.route_info()
  assert route['wireguard_override'] is False and route['wireguard_conflict'] is False
 def test_wireguard_systemd_resolved_conflict_vs_split_dns(self):
  def fake_run(*args,**kw):
   if args[:3]==('systemctl','is-active','systemd-resolved'):return 'active'
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wg0','flags':['UP'],'linkinfo':{'info_kind':'wireguard'}}])
   return ''
  conflict_views={'dns':{'eth0':['127.0.0.1','::1'],'wg0':['10.10.0.1']},'domain':{'eth0':['~.'],'wg0':['~.']},'default-route':{'eth0':['yes'],'wg0':['yes']}}
  with patch.object(network,'run',fake_run),patch.object(network,'link_values',lambda k:conflict_views[k]),patch.object(network.shutil,'which',lambda k:'/usr/bin/resolvectl' if k=='resolvectl' else None):
   route=network.route_info()
  assert route['wireguard_override'] is True and route['wireguard_conflict'] is True and route['local_default'] is False
  split_views={'dns':{'eth0':['127.0.0.1','::1'],'wg0':['10.10.0.1']},'domain':{'eth0':['~.'],'wg0':['~corp.lan']},'default-route':{'eth0':['yes'],'wg0':['no']}}
  with patch.object(network,'run',fake_run),patch.object(network,'link_values',lambda k:split_views[k]),patch.object(network.shutil,'which',lambda k:'/usr/bin/resolvectl' if k=='resolvectl' else None):
   route=network.route_info()
  assert route['wireguard_override'] is False and route['wireguard_conflict'] is False and route['local_default'] is True
 def test_wireguard_resolvconf_interface_file_reports_conflict(self):
  self.resolv.write_text('nameserver 10.20.0.1\nnameserver 127.0.0.1\n')
  rdir=self.state/'resolvconf';rdir.mkdir();(rdir/'wg0.inet').write_text('nameserver 10.20.0.1\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wg0','flags':['UP'],'linkinfo':{'info_kind':'wireguard'}}])
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',(rdir,)),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:None):
   route=network.route_info()
  assert route['wireguard_override'] is True and route['wireguard_conflict'] is True
 def test_resolvconf_symlink_to_resolvectl_falls_back_to_static_resolv_conf(self):
  self.resolv.write_text('nameserver 192.168.5.2\n')
  fake_bin=self.state/'bin';fake_bin.mkdir()
  resolvectl=fake_bin/'resolvectl';resolvectl.write_text('#!/bin/sh\n')
  resolvconf=fake_bin/'resolvconf';resolvconf.symlink_to(resolvectl)
  def fake_run(*args,**kw):
   if args[:3]==('systemctl','is-active','systemd-resolved'):return 'inactive'
   raise AssertionError(f'Unexpected command: {args}')
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:str(resolvconf) if k=='resolvconf' else (str(resolvectl) if k=='resolvectl' else None)):
   assert network.has_resolvconf() is False
   receipt=network.activate(self.state)
   assert receipt=={'applied':True,'changed':True}
   assert json.loads((self.state/'network.json').read_text())['provider']=='file'
   assert 'nameserver 127.0.0.1' in self.resolv.read_text()
   network.restore(self.state)
   assert self.resolv.read_text()=='nameserver 192.168.5.2\n'
 def test_netbird_standalone_wireguard_without_nm_is_detected(self):
  self.resolv.write_text('# Generated by NetBird\nnameserver 127.0.0.153\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wt0','flags':['POINTOPOINT','NOARP','UP'],'linkinfo':{'info_kind':'wireguard'}}])
   if args[1:]==('-j','address','show','dev','wt0'):return json.dumps([{'ifname':'wt0','addr_info':[{'family':'inet','local':'100.88.1.5','prefixlen':16}]}])
   if args[:4]==('nmcli','-t','-f','RUNNING'):return 'running'
   if args[:4]==('nmcli','-t','-f','TYPE,DEVICE'):return '802-3-ethernet:eth0'
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',()),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:'/usr/bin/nmcli' if k=='nmcli' else None):
   route=network.route_info()
  assert route['local_default'] is False
  assert route['wireguard_override'] is True
  assert route['netbird_override'] is True
  assert route['wireguard_conflict'] is False
 def test_netbird_wt0_cgnat_without_comment_marker_is_detected(self):
  self.resolv.write_text('nameserver 100.88.0.1\n')
  def fake_run(*args,**kw):
   if args[1:]==('-j','-d','link','show'):return json.dumps([{'ifname':'wt0','flags':['UP'],'linkinfo':{'info_kind':'wireguard'}}])
   if args[1:]==('-j','address','show','dev','wt0'):return json.dumps([{'ifname':'wt0','addr_info':[{'family':'inet','local':'100.88.1.5','prefixlen':16}]}])
   return ''
  with patch.object(network,'RESOLV',self.resolv),patch.object(network,'RESOLVCONF_DIRS',()),patch.object(network,'run',fake_run),patch.object(network.shutil,'which',lambda k:None):
   route=network.route_info()
  assert route['wireguard_override'] is True
  assert route['netbird_override'] is True
if __name__=='__main__':unittest.main()
