-- Project-wide relationship expansion must seek by asset before root. The
-- original project/root indexes remain useful for root-only traversal.
CREATE INDEX relations_project_from_type ON relations(project_id,from_asset,type,root_id,to_asset);
CREATE INDEX relations_project_to_type ON relations(project_id,to_asset,type,root_id,from_asset);
