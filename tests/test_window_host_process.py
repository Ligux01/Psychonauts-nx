"""Regression for the native getenv/environment-rebuild race in the SDL host."""
import os,threading,time,unittest
from tools.graphics.window_host import WindowHost,Client
class IsolatedWindowHost(unittest.TestCase):
 def test_real_SDL_environment_is_isolated_during_parent_environment_rebuild(self):
  saved=dict(os.environ)
  with WindowHost()as host:
   self.assertNotEqual(host.process.pid,os.getpid());baseline=dict(os.environ);client=Client();done=threading.Event();errors=[]
   def requests():
    try:
     for _ in range(32):client.request(1,64,64,b'Environment isolation regression');client.request(3)
    except BaseException as error:errors.append(repr(error))
    finally:client.close();done.set()
   worker=threading.Thread(target=requests);worker.start();end=time.monotonic()+20;loops=0
   try:
    while not done.is_set()and time.monotonic()<end:
     os.environ.clear();os.environ.update(baseline);loops+=1
   finally:os.environ.clear();os.environ.update(baseline);worker.join(15)
   self.assertFalse(worker.is_alive());self.assertEqual(errors,[]);self.assertGreater(loops,0)
   self.assertEqual(len([e for e in host.events if e['op']=='create'and e['success']]),32)
  self.assertEqual(host.process.returncode,0);self.assertEqual(dict(os.environ),saved)
 def test_child_failure_is_reported_and_environment_restored(self):
  saved=dict(os.environ)
  with self.assertRaisesRegex(RuntimeError,'SDL host exited'):
   with WindowHost()as host:
    host.control.send('unadmitted-test-command');host._receive()
  self.assertNotEqual(host.process.returncode,0);self.assertEqual(dict(os.environ),saved)
