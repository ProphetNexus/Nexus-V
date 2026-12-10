from typing import Dict, List, Any, Tuple, Optional

class mitre_processor:

    def process_matrix(self, data: Dict[str, Any]) -> Dict[str, List[Tuple[Any, ...]]]:
        tactics: List[Tuple[Any, ...]] = []
        techniques: List[Tuple[Any, ...]] = []
        sub_techniques: List[Tuple[Any, ...]] = []
        mappings: List[Tuple[Any, ...]] = []
        
        tactic_id_map: Dict[str, str] = {}
        objects = data.get('objects', [])

        for object_item in objects:
            object_type = object_item.get('type')

            if object_type == 'x-mitre-tactic':
                tactic_id = self._get_external_id(object_item)
                tactic_short_name = object_item.get('x_mitre_shortname', '')
                tactic_id_map[tactic_short_name] = tactic_id

                tactics.append((
                    tactic_id, 
                    object_item.get('name'), 
                    object_item.get('description', ''), 
                    self._get_url(object_item)
                ))

            elif object_type == 'attack-pattern':
                technique_id = self._get_external_id(object_item)
                is_subtechnique = object_item.get('x_mitre_is_subtechnique', False)
                
                for kill_chain_phase in object_item.get('kill_chain_phases', []):
                    phase_name = kill_chain_phase.get('phase_name')
                    if phase_name in tactic_id_map:
                        mappings.append((technique_id, tactic_id_map[phase_name]))

                base_info = (
                    technique_id, 
                    object_item.get('name'), 
                    object_item.get('description', ''), 
                    self._get_url(object_item)
                )
                
                if is_subtechnique:
                    parent_id = technique_id.split('.')[0] if '.' in technique_id else None
                    sub_techniques.append((*base_info, parent_id))
                else:
                    techniques.append((*base_info, None))

        return {
            'tactics': tactics,
            'techniques': techniques,
            'sub_techniques': sub_techniques,
            'mappings': mappings
        }


    def _get_external_id(self, object_item: Dict[str, Any]) -> str:
        for reference in object_item.get('external_references', []):
            if reference.get('source_name') in ['mitre-attack', 'mobile-attack', 'ics-attack']:
                return reference.get('external_id', 'unknown')
        return "unknown"


    def _get_url(self, object_item: Dict[str, Any]) -> str:
        for reference in object_item.get('external_references', []):
            if reference.get('source_name') in ['mitre-attack', 'mobile-attack', 'ics-attack']:
                return reference.get('url', '')
        return ""