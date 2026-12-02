"""Public catalog API over objects and the existing aircraft register."""

import re

from flask import abort, current_app, jsonify, request, url_for
from sqlalchemy import String, and_, cast, func, literal, or_, select, union_all
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement

from models import (Aircraft, AircraftAlias, AircraftMuseum, CatalogExhibit, CatalogItem,
                    DISPLAY_STATUSES, DISPLAY_STATUS_VIEWABLE, Museum, db)
from validation import model_text_errors


_PREFIX = '/api/v1/catalog'
_MAX_ID = 2_147_483_647
_CATEGORY = re.compile(r'[a-z][a-z0-9]*(?:-[a-z0-9]+)*')
_REFERENCE = re.compile(r'(aircraft|object):([1-9][0-9]{0,9})')
_ITEM_FIELDS = ('category', 'name', 'creator', 'identifier', 'date_label', 'description')
_EXHIBIT_FIELDS = ('display_status', 'notes')
_ITEM_MODELS = {'aircraft': Aircraft, 'object': CatalogItem}
_EXHIBIT_MODELS = {'aircraft': AircraftMuseum, 'object': CatalogExhibit}


class _UnionText(FunctionElement):
    """Give MySQL UNION branches a common collation while preserving stored text."""

    type = String()
    inherit_cache = True


@compiles(_UnionText)
def _compile_union_text(element, compiler, **kwargs):
    return compiler.process(next(iter(element.clauses)), **kwargs)


@compiles(_UnionText, 'mysql')
@compiles(_UnionText, 'mariadb')
def _compile_mysql_union_text(element, compiler, **kwargs):
    expression = _compile_union_text(element, compiler, **kwargs)
    return f'CONVERT({expression} USING utf8mb4) COLLATE utf8mb4_unicode_ci'


def _item_row(source, number, **fields):
    return select(literal(source).label('source'), number.label('item_number'),
                  *(_UnionText(fields[field]).label(field) for field in _ITEM_FIELDS))


def _exhibit_row(source, link, item_number):
    return select(literal(source).label('source'), link.id.label('exhibit_number'),
                  item_number.label('item_number'), link.museum_id,
                  _UnionText(link.display_status).label('display_status'),
                  _UnionText(link.notes).label('notes'))


# Read the aircraft records directly so old writes, imports, and merges are
# immediately visible here without copying data or keeping a backfill in sync.
_ITEMS = union_all(
    _item_row(
        'aircraft', Aircraft.id, category=literal('aircraft'),
        name=func.coalesce(func.nullif(Aircraft.aircraft_name, ''), Aircraft.full_designation),
        creator=Aircraft.manufacturer, identifier=Aircraft.tail_number,
        date_label=cast(Aircraft.year_built, String(100)), description=Aircraft.description,
    ),
    _item_row('object', CatalogItem.id, **{field: getattr(CatalogItem, field) for field in _ITEM_FIELDS}),
).subquery('catalog_item_rows')

_EXHIBITS = union_all(
    _exhibit_row('aircraft', AircraftMuseum, AircraftMuseum.aircraft_id),
    _exhibit_row('object', CatalogExhibit, CatalogExhibit.item_id),
).subquery('catalog_exhibit_rows')


def _exhibit_query():
    return (
        select(*_ITEMS.c, _EXHIBITS.c.exhibit_number, _EXHIBITS.c.display_status, _EXHIBITS.c.notes, Museum)
        .select_from(_EXHIBITS)
        .join(_ITEMS, and_(_ITEMS.c.source == _EXHIBITS.c.source,
                          _ITEMS.c.item_number == _EXHIBITS.c.item_number))
        .join(Museum, Museum.id == _EXHIBITS.c.museum_id)
    )


def _item_dict(row):
    return {'id': f'{row["source"]}:{row["item_number"]}',
            **{field: row[field] for field in _ITEM_FIELDS}}


def _exhibit_dict(row):
    item = _item_dict(row)
    museum = row['Museum'].to_dict()
    return {
        'id': f'{row["source"]}:{row["exhibit_number"]}',
        'item_id': item['id'], 'museum_id': museum['id'],
        'display_status': row['display_status'], 'notes': row['notes'],
        'item': item, 'museum': museum,
    }


def _item_detail(source, number):
    query = select(_ITEMS).where(_ITEMS.c.source == source, _ITEMS.c.item_number == number)
    row = db.session.execute(query).mappings().one_or_none()
    if row is None:
        abort(404, description='Catalog item not found.')
    return _item_dict(row)


def _exhibit_detail(source, number):
    query = _exhibit_query().where(_EXHIBITS.c.source == source, _EXHIBITS.c.exhibit_number == number)
    row = db.session.execute(query).mappings().one_or_none()
    if row is None:
        abort(404, description='Catalog exhibit not found.')
    return _exhibit_dict(row)


def _reference(value, field):
    match = _REFERENCE.fullmatch(value) if isinstance(value, str) else None
    if match is None or int(match[2]) > _MAX_ID:
        abort(400, description=f'{field} must be an aircraft:<id> or object:<id> reference.')
    return match[1], int(match[2])


def _positive_id(value, field):
    if type(value) is not int or not 1 <= value <= _MAX_ID:
        abort(400, description=f'{field} must be a positive integer up to {_MAX_ID}.')
    return value


def _query_integer(field, default=None):
    value = request.args.get(field)
    if value is None:
        return default
    return _positive_id(int(value) if re.fullmatch(r'[0-9]{1,10}', value) else None, field)


def _category(value, *, writing=False):
    if not value or len(value) > 50 or not _CATEGORY.fullmatch(value):
        abort(400, description='category must be a lowercase slug of at most 50 characters.')
    if writing and value == 'aircraft':
        abort(400, description='The aircraft category is managed through the aircraft API.')
    return value


def _filter_items(query, *extra_search_columns):
    category = request.args.get('category')
    if category is not None:
        query = query.where(_ITEMS.c.category == _category(category))
    text = request.args.get('q', '').strip()
    if not text:
        return query
    if len(text) > 200:
        abort(400, description='q must be at most 200 characters.')

    columns = (_ITEMS.c.name, _ITEMS.c.creator, _ITEMS.c.identifier, *extra_search_columns)
    alias_ids = select(AircraftAlias.aircraft_id).where(AircraftAlias.alias.icontains(text, autoescape=True))
    matching_aircraft = select(Aircraft.id).where(or_(
        Aircraft.full_designation.icontains(text, autoescape=True),
        Aircraft.model_name.icontains(text, autoescape=True), Aircraft.id.in_(alias_ids),
    ))
    return query.where(or_(
        *(column.icontains(text, autoescape=True) for column in columns),
        and_(_ITEMS.c.source == 'aircraft', _ITEMS.c.item_number.in_(matching_aircraft)),
    ))


def _page(query, serialize, *order):
    page = _query_integer('page', 1)
    per_page = min(max(1, _query_integer('per_page', current_app.config['RESULTS_PER_PAGE'])), 100)
    total = db.session.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.session.execute(query.order_by(*order).offset((page - 1) * per_page).limit(per_page)).mappings()
    return jsonify(results=[serialize(row) for row in rows], total=total, page=page,
                   pages=(total + per_page - 1) // per_page)


def _payload(model, fields, required=()):
    data = request.get_json()
    unexpected = data.keys() - set(fields)
    if unexpected:
        abort(400, description=f'Unexpected fields: {", ".join(sorted(unexpected))}.')
    missing = set(required) - data.keys()
    if missing:
        abort(400, description=f'Missing required fields: {", ".join(sorted(missing))}.')
    for field, value in data.items():
        if isinstance(value, str):
            try:
                value.encode('utf-8')
            except UnicodeEncodeError:
                abort(400, description=f'{field} must be valid UTF-8 text.')
    errors = model_text_errors(data, model)
    if errors:
        abort(400, description=f'{errors[0]["field"]} {errors[0]["message"]}.')
    return data


def _item_payload(*required):
    data = _payload(CatalogItem, _ITEM_FIELDS, required)
    for field in data.keys() - {'description'}:
        if isinstance(data[field], str):
            data[field] = data[field].strip() or None
    if 'category' in data:
        _category(data['category'], writing=True)
    if 'name' in data and not data['name']:
        abort(400, description='name must be nonempty text.')
    return data


def _exhibit_payload(*required):
    data = _payload(CatalogExhibit, (*_EXHIBIT_FIELDS, *required), required)
    if 'display_status' in data and data['display_status'] not in DISPLAY_STATUSES:
        abort(400, description=f'display_status must be one of {", ".join(DISPLAY_STATUSES)}.')
    return data


def _editable_object(item_ref):
    source, number = _reference(item_ref, 'item_id')
    if source == 'aircraft':
        abort(405, valid_methods=['GET', 'HEAD', 'OPTIONS'],
              description='Use the aircraft API to edit or delete aircraft records.')
    return db.one_or_404(select(CatalogItem).where(CatalogItem.id == number).with_for_update())


def _editable_exhibit(exhibit_ref):
    source, number = _reference(exhibit_ref, 'exhibit_id')
    model = _EXHIBIT_MODELS[source]
    return source, db.one_or_404(select(model).where(model.id == number).with_for_update())


def register_catalog(app, api_auth_required, can_write_museum, increment_contribution):
    def save(record, source, detail):
        db.session.add(record)
        db.session.flush()
        result = detail(source, record.id)
        increment_contribution()
        db.session.commit()
        return result

    def delete(record, source):
        reference = f'{source}:{record.id}'
        db.session.delete(record)
        increment_contribution()
        db.session.commit()
        return jsonify(deleted=True, id=reference)

    @app.get(f'{_PREFIX}/items')
    def list_catalog_items():
        return _page(_filter_items(select(_ITEMS)), _item_dict,
                     func.lower(_ITEMS.c.name), _ITEMS.c.source, _ITEMS.c.item_number)

    @app.get(f'{_PREFIX}/items/<item_ref>')
    def get_catalog_item(item_ref):
        return jsonify(_item_detail(*_reference(item_ref, 'item_id')))

    @app.post(f'{_PREFIX}/items')
    @api_auth_required('readwrite')
    def create_catalog_item():
        item = CatalogItem(**_item_payload('category', 'name'))
        result = save(item, 'object', _item_detail)
        return jsonify(result), 201, {'Location': url_for('get_catalog_item', item_ref=result['id'])}

    @app.patch(f'{_PREFIX}/items/<item_ref>')
    @api_auth_required('readwrite')
    def update_catalog_item(item_ref):
        item = _editable_object(item_ref)
        for field, value in _item_payload().items():
            setattr(item, field, value)
        return jsonify(save(item, 'object', _item_detail))

    @app.delete(f'{_PREFIX}/items/<item_ref>')
    @api_auth_required('admin')
    def delete_catalog_item(item_ref):
        return delete(_editable_object(item_ref), 'object')

    @app.get(f'{_PREFIX}/exhibits')
    def list_catalog_exhibits():
        query = _filter_items(_exhibit_query(), Museum.name, Museum.city)
        museum_id = _query_integer('museum_id')
        if museum_id is not None:
            query = query.where(_EXHIBITS.c.museum_id == museum_id)
        item_ref = request.args.get('item_id')
        if item_ref is not None:
            source, number = _reference(item_ref, 'item_id')
            query = query.where(_EXHIBITS.c.source == source, _EXHIBITS.c.item_number == number)
        if request.args.get('visible_only', '').lower() in ('1', 'true', 'yes'):
            query = query.where(_EXHIBITS.c.display_status == DISPLAY_STATUS_VIEWABLE)
        return _page(query, _exhibit_dict, func.lower(Museum.name), Museum.id,
                     func.lower(_ITEMS.c.name), _EXHIBITS.c.source, _EXHIBITS.c.exhibit_number)

    @app.get(f'{_PREFIX}/exhibits/<exhibit_ref>')
    def get_catalog_exhibit(exhibit_ref):
        return jsonify(_exhibit_detail(*_reference(exhibit_ref, 'exhibit_id')))

    @app.post(f'{_PREFIX}/exhibits')
    @api_auth_required('readwrite')
    def create_catalog_exhibit():
        data = _exhibit_payload('item_id', 'museum_id')
        source, number = _reference(data.pop('item_id'), 'item_id')
        museum_id = _positive_id(data['museum_id'], 'museum_id')
        db.get_or_404(Museum, museum_id)
        if not can_write_museum(museum_id):
            abort(403, description='You do not have access to that museum.')
        db.get_or_404(_ITEM_MODELS[source], number)
        if source == 'aircraft':
            exhibit = AircraftMuseum(aircraft_id=number, **data)
        else:
            exhibit = CatalogExhibit(item_id=number, **data)
        result = save(exhibit, source, _exhibit_detail)
        return jsonify(result), 201, {'Location': url_for('get_catalog_exhibit', exhibit_ref=result['id'])}

    @app.patch(f'{_PREFIX}/exhibits/<exhibit_ref>')
    @api_auth_required('readwrite')
    def update_catalog_exhibit(exhibit_ref):
        source, exhibit = _editable_exhibit(exhibit_ref)
        if not can_write_museum(exhibit.museum_id):
            abort(403, description='You do not have access to that museum.')
        for field, value in _exhibit_payload().items():
            setattr(exhibit, field, value)
        return jsonify(save(exhibit, source, _exhibit_detail))

    @app.delete(f'{_PREFIX}/exhibits/<exhibit_ref>')
    @api_auth_required('admin')
    def delete_catalog_exhibit(exhibit_ref):
        source, exhibit = _editable_exhibit(exhibit_ref)
        return delete(exhibit, source)
