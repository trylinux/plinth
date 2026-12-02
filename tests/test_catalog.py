import pytest


ITEMS = '/api/v1/catalog/items'
EXHIBITS = '/api/v1/catalog/exhibits'


def _create_item(client, **fields):
    response = client.post(ITEMS, json={'category': 'locomotive', 'name': 'City of York', **fields})
    assert response.status_code == 201, response.json
    return response.json


def _create_exhibit(client, item_id, museum_id, **fields):
    response = client.post(EXHIBITS, json={'item_id': item_id, 'museum_id': museum_id, **fields})
    assert response.status_code == 201, response.json
    return response.json


def test_catalog_lists_aircraft_and_objects_without_changing_legacy_responses(
        admin_client, make_aircraft, make_museum, make_link):
    aircraft = make_aircraft(model='C-130', aircraft_name='Flying Boxcar', tail_number='123', year_built=1968)
    museum = make_museum()
    old_link = make_link(aircraft, museum, display_status='in_storage')
    legacy_paths = ['/api/v1/exhibits', f'/api/v1/museums/{museum.id}',
                    f'/api/v1/aircraft/{aircraft.id}', '/api/v1/aircraft/search']
    before = {path: admin_client.get(path).json for path in legacy_paths}

    item = _create_item(admin_client, creator='North British', identifier='23065', date_label='c. 1929')
    link = _create_exhibit(admin_client, item['id'], museum.id)
    aircraft_id = f'aircraft:{aircraft.id}'
    items = admin_client.get(ITEMS, query_string={'per_page': 1}).json
    assert items == {'results': [item], 'total': 2, 'page': 1, 'pages': 2}
    aircraft_item = admin_client.get(ITEMS, query_string={'per_page': 1, 'page': 2}).json['results'][0]
    assert aircraft_item == {
        'id': aircraft_id, 'category': 'aircraft', 'name': 'Flying Boxcar', 'creator': 'Lockheed',
        'identifier': '123', 'date_label': '1968', 'description': None,
    }
    assert admin_client.get(f'{ITEMS}/{aircraft_id}').json == aircraft_item
    assert admin_client.get(ITEMS, query_string={'q': 'C-130'}).json['results'] == [aircraft_item]
    assert admin_client.get(ITEMS, query_string={'category': 'locomotive'}).json['results'] == [item]

    params = {'museum_id': museum.id}
    exhibits = admin_client.get(EXHIBITS, query_string=params).json
    assert [row['id'] for row in exhibits['results']] == [link['id'], f'aircraft:{old_link.id}']
    assert exhibits['results'][1]['item'] == aircraft_item
    assert admin_client.get(EXHIBITS, query_string={**params, 'visible_only': 'true'}).json['results'] == [link]
    assert admin_client.get(EXHIBITS, query_string={'item_id': item['id']}).json['results'] == [link]
    assert admin_client.get(f'{EXHIBITS}/{link["id"]}').json == link
    assert link['item'] == item and link['museum']['id'] == museum.id
    assert {path: admin_client.get(path).json for path in legacy_paths} == before


def test_legacy_and_generalized_exhibit_writes_share_aircraft_links(admin_client, make_aircraft, make_museum):
    aircraft, museum = make_aircraft(), make_museum()
    item_path = f'{ITEMS}/aircraft:{aircraft.id}'
    link = _create_exhibit(admin_client, f'aircraft:{aircraft.id}', museum.id)
    legacy_id = int(link['id'].split(':')[1])
    assert admin_client.get('/api/v1/exhibits').json['results'][0]['id'] == legacy_id

    assert admin_client.patch(f'/api/v1/exhibits/{legacy_id}', json={'notes': 'Legacy edit'}).status_code == 200
    link_path = f'{EXHIBITS}/{link["id"]}'
    assert admin_client.get(link_path).json['notes'] == 'Legacy edit'
    assert admin_client.patch(link_path, json={'display_status': 'in_storage'}).status_code == 200
    assert admin_client.get('/api/v1/exhibits').json['results'][0]['display_status'] == 'in_storage'
    assert admin_client.patch(item_path, json={'name': 'New name'}).status_code == 405
    assert admin_client.delete(link_path).status_code == 200
    assert admin_client.get('/api/v1/exhibits').json['total'] == 0


def test_object_crud_and_collection_cascades(admin_client, make_museum):
    item = _create_item(admin_client, category='sculpture', name='  Bronze Bust  ', description='Cast bronze')
    item_path = f'{ITEMS}/{item["id"]}'
    assert item['name'] == 'Bronze Bust'
    response = admin_client.patch(item_path, json={'identifier': '1998.2', 'description': None})
    assert response.status_code == 200 and response.json['description'] is None
    assert admin_client.get(item_path).json['identifier'] == '1998.2'

    first, second = make_museum(), make_museum()
    _create_exhibit(admin_client, item['id'], first.id)
    link = _create_exhibit(admin_client, item['id'], second.id, display_status='under_restoration')
    duplicate = admin_client.post(EXHIBITS, json={'item_id': item['id'], 'museum_id': second.id})
    assert duplicate.status_code == 409
    assert admin_client.delete(f'/api/v1/museums/{first.id}').status_code == 200
    assert admin_client.get(EXHIBITS).json['results'] == [link]
    assert admin_client.delete(item_path).status_code == 200
    assert admin_client.get(item_path).status_code == 404
    assert admin_client.get(EXHIBITS).json['total'] == 0


def test_catalog_write_access_and_museum_scope(app, manager_user, viewer_user, make_museum, db_session):
    from models import ApiKey, UserMuseumAssignment

    museum, other_museum = make_museum(), make_museum()
    db_session.add(UserMuseumAssignment(user_id=manager_user.id, museum_id=museum.id))
    manager_key_record, manager_key = ApiKey.generate(manager_user.id, permissions='readwrite')
    viewer_key_record, viewer_key = ApiKey.generate(viewer_user.id, permissions='read')
    db_session.add_all([manager_key_record, viewer_key_record])
    db_session.commit()
    client = app.test_client()
    read_only = {'Authorization': f'Bearer {viewer_key}'}
    write = {'Authorization': f'Bearer {manager_key}'}
    data = {'category': 'taxidermy', 'name': 'Red Fox'}
    assert client.post(ITEMS, json=data).status_code == 401
    assert client.post(ITEMS, json=data, headers=read_only).status_code == 403
    item = client.post(ITEMS, json=data, headers=write)
    assert item.status_code == 201, item.json
    item_id = item.json['id']
    payload = {'item_id': item_id, 'museum_id': other_museum.id}
    assert client.post(EXHIBITS, json=payload, headers=write).status_code == 403
    payload['museum_id'] = museum.id
    link = client.post(EXHIBITS, json=payload, headers=write)
    assert link.status_code == 201, link.json
    link_path = f'{EXHIBITS}/{link.json["id"]}'
    assert client.patch(link_path, json={'display_status': 'in_storage'}, headers=write).status_code == 200
    assert client.delete(link_path, headers=write).status_code == 403
    assert client.delete(f'{ITEMS}/{item_id}', headers=write).status_code == 403
    assert client.get(ITEMS).json['total'] == 1


@pytest.mark.parametrize('fields', [
    {'category': 'aircraft', 'name': 'Reserved'},
    {'category': 'Invalid category', 'name': 'Wrong slug'},
    {'category': 'painting', 'name': ' '},
    {'category': 'painting', 'name': 'a' * 201},
    {'category': 'painting', 'name': 'Valid', 'identifier': 123},
    {'category': 'painting', 'name': 'Valid', 'unknown': 'field'},
    {'category': 'painting', 'name': '\ud800'},
])
def test_invalid_items_are_rejected_without_writes(admin_client, fields):
    assert admin_client.post(ITEMS, json=fields).status_code == 400
    assert admin_client.get(ITEMS).json['total'] == 0


def test_exhibit_write_rejects_invalid_references_states_and_metadata(admin_client, make_museum):
    item, museum = _create_item(admin_client), make_museum()
    payload = {'item_id': item['id'], 'museum_id': museum.id}
    for changes, status in [({'item_id': 'object:0'}, 400), ({'item_id': 'object:300'}, 404),
                            ({'museum_id': True}, 400), ({'museum_id': 300}, 404),
                            ({'display_status': 'invalid'}, 400), ({'notes': ['text']}, 400)]:
        assert admin_client.post(EXHIBITS, json={**payload, **changes}).status_code == status
    link = _create_exhibit(admin_client, item['id'], museum.id)
    path = f'{EXHIBITS}/{link["id"]}'
    assert admin_client.patch(path, json={'museum_id': 300}).status_code == 400
    assert admin_client.get(path).json == link


def test_museum_merge_moves_object_links_and_preserves_notes(admin_client, make_museum):
    keep, drop = make_museum(), make_museum()
    item, other = _create_item(admin_client), _create_item(admin_client, name='Signal lamp')
    kept_link = _create_exhibit(admin_client, item['id'], keep.id, notes='Keep notes')
    _create_exhibit(admin_client, item['id'], drop.id, notes='Drop notes')
    moved_link = _create_exhibit(admin_client, other['id'], drop.id)

    response = admin_client.post(f'/api/v1/museums/{keep.id}/merge', json={
        'drop_id': drop.id, 'expected_aircraft_ids': [],
    })
    assert response.status_code == 200, response.json
    results = admin_client.get(EXHIBITS, query_string={'museum_id': keep.id}).json['results']
    assert [row['id'] for row in results] == [kept_link['id'], moved_link['id']]
    assert results[0]['notes'] == 'Keep notes\n\nDrop notes'


def test_object_status_conflict_rolls_back_museum_merge(
        admin_client, make_aircraft, make_link, make_museum):
    keep, drop = make_museum(), make_museum()
    aircraft = make_aircraft()
    aircraft_link = make_link(aircraft, drop)
    item = _create_item(admin_client)
    first = _create_exhibit(admin_client, item['id'], keep.id)
    second = _create_exhibit(admin_client, item['id'], drop.id, display_status='in_storage')

    response = admin_client.post(f'/api/v1/museums/{keep.id}/merge', json={
        'drop_id': drop.id, 'expected_aircraft_ids': [aircraft.id],
    })
    assert response.status_code == 409
    assert admin_client.get(f'{EXHIBITS}/{first["id"]}').json == first
    assert admin_client.get(f'{EXHIBITS}/{second["id"]}').json == second
    assert admin_client.get(f'{EXHIBITS}/aircraft:{aircraft_link.id}').json['museum_id'] == drop.id


def test_manager_cannot_edit_exhibits_at_other_museums(app, admin_client, manager_user, make_museum, db_session):
    from models import ApiKey

    record, key = ApiKey.generate(manager_user.id, permissions='readwrite')
    db_session.add(record)
    db_session.commit()
    museum = make_museum()
    item = _create_item(admin_client)
    link = _create_exhibit(admin_client, item['id'], museum.id, notes='Original')
    path = f'{EXHIBITS}/{link["id"]}'
    response = app.test_client().patch(path, json={'notes': 'Changed'},
                                       headers={'Authorization': f'Bearer {key}'})
    assert response.status_code == 403
    assert admin_client.get(path).json == link
