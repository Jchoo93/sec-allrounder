-- 알림을 '이벤트 1건당 1회' 에서 '새 발생분마다, 같은 group_key 는 60초 창 안에서 1회' 로 바꾼다.
-- (같은 5분 dedupe 버킷 안에서 60초가 지난 뒤 다시 발생하면 다시 알린다)
alter table events add column if not exists notified_count int not null default 0;
drop index if exists notifications_event;
create index if not exists notifications_event_id on notifications (event_id);
alter table notifications add column if not exists occurrence_count int;
-- 기존 설치 업그레이드: 이미 알림이 나간 이벤트는 지금까지의 발생분을 '알림 완료'로 간주(재발송 방지)
update events e set notified_count = e.occurrence_count
 where exists (select 1 from notifications n where n.event_id = e.id);
