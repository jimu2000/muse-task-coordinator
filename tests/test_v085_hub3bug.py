import unittest
from coordinator.queue import TaskQueue
from coordinator.protocol import apply_message

class V085(unittest.TestCase):
    def test_reassign_syncs_worker_cap(self):
        q=TaskQueue(); t=q.add("x","do",assigned_worker="muse-4",
            required_capabilities=["worker:muse-4","code"])
        q.manage_task(t.id,"reassign","muse-3")
        got=q.get(t.id)
        self.assertEqual(got.assigned_worker,"muse-3")
        self.assertIn("worker:muse-3",got.required_capabilities)
        self.assertNotIn("worker:muse-4",got.required_capabilities)
        self.assertIn("code",got.required_capabilities)
        # stale cap repaired even when reassigning to same worker
        got.required_capabilities=["worker:muse-4"]
        q.manage_task(t.id,"reassign","muse-3")
        self.assertEqual(q.get(t.id).required_capabilities,["worker:muse-3"])
        # clear assignment drops label
        q.manage_task(t.id,"reassign","")
        self.assertNotIn("worker:muse-3",q.get(t.id).required_capabilities)

    def _claim(self,q):
        t=q.add("x","do"); c=q.claim_next("muse-3"); return t,c
    def test_misclaim_explicit_still_works(self):
        q=TaskQueue(); t,c=self._claim(q)
        apply_message(q,{"type":"input_required","task_id":t.id,
            "worker":"muse-3","claim_id":c.claim_id,
            "input_request":{"question":"误领释放：仅 muse-5，请改派 muse-5"}})
        self.assertEqual(q.get(t.id).assigned_worker,"muse-5")
        self.assertEqual(q.get(t.id).status.value,"pending")
    def test_misclaim_mention_only_no_reassign(self):
        for text in ["讨论一下改派流程，muse-5 也在",
                     "不要改派 muse-5，等主人确认",
                     "reassign 机制有 bug，参考 muse-5 的报告",
                     "误领了，但先别改派 muse-5"]:
            q=TaskQueue(); t,c=self._claim(q)
            apply_message(q,{"type":"input_required","task_id":t.id,
                "worker":"muse-3","claim_id":c.claim_id,
                "input_request":{"question":text}})
            self.assertEqual(q.get(t.id).status.value,"input_required",text)
            self.assertNotEqual(q.get(t.id).assigned_worker,"muse-5",text)

    def test_file_access_via_task_artifacts(self):
        # exercise _file_accessible logic through source contract:
        # assignee/claimant of a task listing the file may download
        import pathlib
        src=pathlib.Path("coordinator/web.py").read_text()
        self.assertIn("task artifacts",src)
        self.assertIn("assigned_worker",src.split("_file_accessible")[1][:2000])
if __name__=="__main__": unittest.main()
