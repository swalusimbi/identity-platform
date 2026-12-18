DROP INDEX IF EXISTS "audit_logs_client_action_idx";--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "account_tokens_expires_idx" ON "account_tokens" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "api_keys_service_account_idx" ON "api_keys" USING btree ("service_account_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "audit_logs_client_action_created_idx" ON "audit_logs" USING btree ("client_id","action","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "audit_logs_client_actor_created_idx" ON "audit_logs" USING btree ("client_id","actor_id","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "audit_logs_client_target_created_idx" ON "audit_logs" USING btree ("client_id","target_id","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "role_permissions_permission_idx" ON "role_permissions" USING btree ("permission_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "service_account_roles_role_idx" ON "service_account_roles" USING btree ("role_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "user_roles_role_idx" ON "user_roles" USING btree ("role_id");